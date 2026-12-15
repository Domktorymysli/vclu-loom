package securechannel

import (
	"errors"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// ResumptionIDSize is the length of a resumption ID (4.14.2.3).
const ResumptionIDSize = 16

// Bounds of encrypted2 and encrypted3 with their MIC, as CHIP's ParseSigma2/ParseSigma3: the
// largest TBEData (two 400-byte certificates, signature, resumption ID, 4 bytes of TLV
// overhead each, 128 bytes for future fields, 2 for the structure).
const (
	maxEncrypted2 = 400 + 4 + 400 + 4 + mcrypto.SignatureSize + 4 + ResumptionIDSize + 4 + 128 + 4 + 2 // 1030
	maxEncrypted3 = 400 + 4 + 400 + 4 + mcrypto.SignatureSize + 4 + 128 + 4 + 2                        // 1010
)

// Sigma1 is sigma-1-struct (4.14.2.3).
type Sigma1 struct {
	InitiatorRandom    []byte
	InitiatorSessionID uint16
	DestinationID      []byte
	InitiatorEphPubKey []byte
	SessionParams      dm.Optional[SessionParameters] // initiatorSessionParams
	ResumptionID       []byte                         // with InitiatorResumeMIC, or neither
	InitiatorResumeMIC []byte
}

// Resumption reports a Sigma1 with Resumption (4.14.2.2).
func (m *Sigma1) Resumption() bool { return m.ResumptionID != nil }

// Encode writes Sigma1 as an anonymous structure.
func (m *Sigma1) Encode() ([]byte, error) {
	if len(m.InitiatorEphPubKey) != mcrypto.PublicKeySize || (m.ResumptionID == nil) != (m.InitiatorResumeMIC == nil) {
		return nil, ErrInvalidParameter
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), m.InitiatorRandom)
	w.Uint(tlv.Context(2), uint64(m.InitiatorSessionID))
	w.OctetString(tlv.Context(3), m.DestinationID)
	w.OctetString(tlv.Context(4), m.InitiatorEphPubKey)
	if p, ok := m.SessionParams.Get(); ok {
		p.write(w, tlv.Context(5))
	}
	if m.ResumptionID != nil {
		w.OctetString(tlv.Context(6), m.ResumptionID)
		w.OctetString(tlv.Context(7), m.InitiatorResumeMIC)
	}
	w.End()
	return w.Bytes()
}

// errResumptionFields is Validate Sigma1 step 1: one of resumptionID and initiatorResumeMIC.
var errResumptionFields = errors.New("securechannel: Sigma1 with only one resumption field")

// DecodeSigma1 decodes and checks a Sigma1 payload.
func DecodeSigma1(b []byte) (Sigma1, error) {
	var m Sigma1
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			m.InitiatorRandom, err = getBytes(r, RandomSize, RandomSize)
		case 2:
			m.InitiatorSessionID, err = dm.GetUint[uint16](r, 16, false)
		case 3:
			m.DestinationID, err = getBytes(r, mcrypto.HashSize, mcrypto.HashSize)
		case 4:
			m.InitiatorEphPubKey, err = getBytes(r, mcrypto.PublicKeySize, mcrypto.PublicKeySize)
		case 5:
			var p SessionParameters
			p, err = readSessionParameters(r)
			m.SessionParams = dm.Some(p)
		case 6:
			m.ResumptionID, err = getBytes(r, ResumptionIDSize, ResumptionIDSize)
		case 7:
			m.InitiatorResumeMIC, err = getBytes(r, mcrypto.AEADMICSize, mcrypto.AEADMICSize)
		default:
			return errSkip
		}
		seen |= 1 << tag
		return err
	})
	switch {
	case err != nil:
	case seen&0b11110 != 0b11110:
		err = errMissing
	case (m.ResumptionID == nil) != (m.InitiatorResumeMIC == nil):
		err = errResumptionFields
	}
	return m, err
}

// Sigma2 is sigma-2-struct (4.14.2.3).
type Sigma2 struct {
	ResponderRandom    []byte
	ResponderSessionID uint16
	ResponderEphPubKey []byte
	Encrypted2         []byte                         // TBEData2Encrypted with its MIC
	SessionParams      dm.Optional[SessionParameters] // responderSessionParams
}

// Encode writes Sigma2 as an anonymous structure.
func (m *Sigma2) Encode() ([]byte, error) {
	if len(m.ResponderEphPubKey) != mcrypto.PublicKeySize || len(m.Encrypted2) <= mcrypto.AEADMICSize {
		return nil, ErrInvalidParameter
	}
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), m.ResponderRandom)
	w.Uint(tlv.Context(2), uint64(m.ResponderSessionID))
	w.OctetString(tlv.Context(3), m.ResponderEphPubKey)
	w.OctetString(tlv.Context(4), m.Encrypted2)
	if p, ok := m.SessionParams.Get(); ok {
		p.write(w, tlv.Context(5))
	}
	w.End()
	return w.Bytes()
}

// DecodeSigma2 decodes and checks a Sigma2 payload.
func DecodeSigma2(b []byte) (Sigma2, error) {
	var m Sigma2
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			m.ResponderRandom, err = getBytes(r, RandomSize, RandomSize)
		case 2:
			m.ResponderSessionID, err = dm.GetUint[uint16](r, 16, false)
		case 3:
			m.ResponderEphPubKey, err = getBytes(r, mcrypto.PublicKeySize, mcrypto.PublicKeySize)
		case 4:
			m.Encrypted2, err = getBytes(r, mcrypto.AEADMICSize+1, maxEncrypted2)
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

// Sigma2Resume is sigma-2-resume-struct (4.14.2.3).
type Sigma2Resume struct {
	ResumptionID       []byte
	Sigma2ResumeMIC    []byte
	ResponderSessionID uint16
	SessionParams      dm.Optional[SessionParameters] // responderSessionParams
}

// Encode writes Sigma2_Resume as an anonymous structure.
func (m *Sigma2Resume) Encode() ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), m.ResumptionID)
	w.OctetString(tlv.Context(2), m.Sigma2ResumeMIC)
	w.Uint(tlv.Context(3), uint64(m.ResponderSessionID))
	if p, ok := m.SessionParams.Get(); ok {
		p.write(w, tlv.Context(4))
	}
	w.End()
	return w.Bytes()
}

// DecodeSigma2Resume decodes and checks a Sigma2_Resume payload.
func DecodeSigma2Resume(b []byte) (Sigma2Resume, error) {
	var m Sigma2Resume
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch tag {
		case 1:
			m.ResumptionID, err = getBytes(r, ResumptionIDSize, ResumptionIDSize)
		case 2:
			m.Sigma2ResumeMIC, err = getBytes(r, mcrypto.AEADMICSize, mcrypto.AEADMICSize)
		case 3:
			m.ResponderSessionID, err = dm.GetUint[uint16](r, 16, false)
		case 4:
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

// Sigma3 is sigma-3-struct (4.14.2.3).
type Sigma3 struct {
	Encrypted3 []byte // TBEData3Encrypted with its MIC
}

// Encode writes Sigma3 as an anonymous structure.
func (m *Sigma3) Encode() ([]byte, error) {
	if len(m.Encrypted3) <= mcrypto.AEADMICSize {
		return nil, ErrInvalidParameter
	}
	return encodeOctets(m.Encrypted3)
}

// DecodeSigma3 decodes and checks a Sigma3 payload.
func DecodeSigma3(b []byte) (Sigma3, error) {
	var m Sigma3
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		if tag != 1 {
			return errSkip
		}
		m.Encrypted3, err = getBytes(r, mcrypto.AEADMICSize+1, maxEncrypted3)
		return err
	})
	if err == nil && m.Encrypted3 == nil {
		err = errMissing
	}
	return m, err
}

// TBEData is sigma-2-tbedata (with ResumptionID) or sigma-3-tbedata (without), 4.14.2.3.
type TBEData struct {
	NOC, ICAC    []byte // Matter TLV certificates; ICAC nil when absent
	Signature    []byte
	ResumptionID []byte // Sigma2 only
}

// Encode writes the structure; ResumptionID is written when set.
func (m *TBEData) Encode() ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), m.NOC)
	if m.ICAC != nil {
		w.OctetString(tlv.Context(2), m.ICAC)
	}
	w.OctetString(tlv.Context(3), m.Signature)
	if m.ResumptionID != nil {
		w.OctetString(tlv.Context(4), m.ResumptionID)
	}
	w.End()
	return w.Bytes()
}

// DecodeTBEData2 decodes sigma-2-tbedata.
func DecodeTBEData2(b []byte) (TBEData, error) { return decodeTBE(b, true) }

// DecodeTBEData3 decodes sigma-3-tbedata.
func DecodeTBEData3(b []byte) (TBEData, error) { return decodeTBE(b, false) }

func decodeTBE(b []byte, sigma2 bool) (TBEData, error) {
	var m TBEData
	seen := 0
	err := decodeMessage(b, func(r *tlv.Reader, tag uint32) (err error) {
		switch {
		case tag == 1:
			m.NOC, err = getBytes(r, 1, cert.MaxTLVSize)
		case tag == 2:
			m.ICAC, err = getBytes(r, 1, cert.MaxTLVSize)
		case tag == 3:
			m.Signature, err = getBytes(r, mcrypto.SignatureSize, mcrypto.SignatureSize)
		case tag == 4 && sigma2:
			m.ResumptionID, err = getBytes(r, ResumptionIDSize, ResumptionIDSize)
		default:
			return errSkip
		}
		seen |= 1 << tag
		return err
	})
	want := 0b1010
	if sigma2 {
		want = 0b11010
	}
	if err == nil && seen&want != want {
		err = errMissing
	}
	return m, err
}

// encodeTBS writes sigma-2-tbsdata or sigma-3-tbsdata: sender NOC, ICAC, the sender's and
// the receiver's ephemeral public keys (4.14.2.3).
func encodeTBS(noc, icac, senderPub, receiverPub []byte) ([]byte, error) {
	w := tlv.NewWriter()
	w.StartStruct(tlv.Anonymous())
	w.OctetString(tlv.Context(1), noc)
	if icac != nil {
		w.OctetString(tlv.Context(2), icac)
	}
	w.OctetString(tlv.Context(3), senderPub)
	w.OctetString(tlv.Context(4), receiverPub)
	w.End()
	return w.Bytes()
}
