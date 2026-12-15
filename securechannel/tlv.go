package securechannel

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// ErrMalformed is returned for a payload that does not follow its TLV schema.
var ErrMalformed = errors.New("securechannel: malformed message")

// errSkip tells readStruct a context tag is not in the schema (4.14.1.2: ignored).
var errSkip = errors.New("skip")

// decodeMessage reads b as exactly one anonymous structure (4.14.1.2) and
// calls field for each context-tagged member. Known tags must come in
// increasing order ([tag-order]); unknown ones are ignored.
func decodeMessage(b []byte, field func(r *tlv.Reader, tag uint32) error) error {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if r.Tag().Kind != tlv.TagAnonymous {
		return ErrMalformed
	}
	if err := readStruct(r, field); err != nil {
		return err
	}
	if err := r.Next(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: data after the structure", ErrMalformed)
	}
	return nil
}

// readStruct walks the structure r is on, in tag order; unknown tags are skipped.
func readStruct(r *tlv.Reader, field func(r *tlv.Reader, tag uint32) error) error {
	if err := dm.EnterStruct(r); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	last := int64(-1)
	for {
		tag, ok, err := dm.NextField(r)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		if !ok {
			return nil
		}
		if int64(tag) <= last {
			return fmt.Errorf("%w: tag %d out of order", ErrMalformed, tag)
		}
		switch err := field(r, tag); {
		case errors.Is(err, errSkip):
		case err != nil:
			return fmt.Errorf("%w: tag %d: %w", ErrMalformed, tag, err)
		default:
			last = int64(tag)
		}
	}
}

// getBytes reads an octet string of length in [lo, hi], copied.
func getBytes(r *tlv.Reader, lo, hi int) ([]byte, error) {
	b, err := dm.GetBytes(r)
	if err != nil {
		return nil, err
	}
	if len(b) < lo || len(b) > hi {
		return nil, fmt.Errorf("length %d", len(b))
	}
	return b, nil
}

// MaxRetryInterval is the largest SESSION_IDLE_INTERVAL and
// SESSION_ACTIVE_INTERVAL in milliseconds (4.3.4, SII and SAI keys).
const MaxRetryInterval = 3_600_000

// SessionParameters is the session-parameter-struct of 4.13.1. Absent fields
// take the Table 23 defaults or the backward-compatible values 4.13.1 gives.
type SessionParameters struct {
	IdleInterval             dm.Optional[uint32] // ms, tag 1
	ActiveInterval           dm.Optional[uint32] // ms, tag 2
	ActiveThreshold          dm.Optional[uint16] // ms, tag 3
	DataModelRevision        dm.Optional[uint16] // tag 4
	InteractionModelRevision dm.Optional[uint16] // tag 5
	SpecificationVersion     dm.Optional[uint32] // tag 6
	MaxPathsPerInvoke        dm.Optional[uint16] // tag 7
	SupportedTransports      dm.Optional[uint16] // tag 8
	MaxTCPMessageSize        dm.Optional[uint32] // tag 9
}

// DefaultSessionParameters carries the MRP defaults of Table 23 explicitly.
func DefaultSessionParameters() SessionParameters {
	d := exchange.DefaultSessionParams()
	return SessionParameters{
		IdleInterval:    dm.Some(uint32(d.IdleInterval.Milliseconds())),
		ActiveInterval:  dm.Some(uint32(d.ActiveInterval.Milliseconds())),
		ActiveThreshold: dm.Some(uint16(d.ActiveThreshold.Milliseconds())),
	}
}

// MRP returns the parameters MRP uses, with Table 23 defaults for absent ones.
func (p SessionParameters) MRP() exchange.SessionParams {
	d := exchange.DefaultSessionParams()
	// SII and SAI SHALL NOT exceed 1 hour (4.3.4); a larger value from the peer is clamped.
	ms := func(v uint64) time.Duration { return time.Duration(min(v, MaxRetryInterval)) * time.Millisecond }
	if v, ok := p.IdleInterval.Get(); ok {
		d.IdleInterval = ms(uint64(v))
	}
	if v, ok := p.ActiveInterval.Get(); ok {
		d.ActiveInterval = ms(uint64(v))
	}
	if v, ok := p.ActiveThreshold.Get(); ok {
		d.ActiveThreshold = ms(uint64(v))
	}
	return d
}

// write encodes the present fields under tag t; if any tag after 2 is present
// SESSION_ACTIVE_INTERVAL is written too (4.13.1, backward compatibility).
func (p *SessionParameters) write(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	put32 := func(tag uint8, o dm.Optional[uint32]) {
		if v, ok := o.Get(); ok {
			w.Uint(tlv.Context(tag), uint64(v))
		}
	}
	put16 := func(tag uint8, o dm.Optional[uint16]) {
		if v, ok := o.Get(); ok {
			w.Uint(tlv.Context(tag), uint64(v))
		}
	}
	active := p.ActiveInterval
	later := p.ActiveThreshold.Present() || p.DataModelRevision.Present() || p.InteractionModelRevision.Present() ||
		p.SpecificationVersion.Present() || p.MaxPathsPerInvoke.Present() || p.SupportedTransports.Present() ||
		p.MaxTCPMessageSize.Present()
	if !active.Present() && later {
		active = dm.Some(uint32(exchange.DefaultSessionParams().ActiveInterval.Milliseconds()))
	}
	put32(1, p.IdleInterval)
	put32(2, active)
	put16(3, p.ActiveThreshold)
	put16(4, p.DataModelRevision)
	put16(5, p.InteractionModelRevision)
	put32(6, p.SpecificationVersion)
	put16(7, p.MaxPathsPerInvoke)
	put16(8, p.SupportedTransports)
	put32(9, p.MaxTCPMessageSize)
	w.End()
}

// readSessionParameters decodes the structure r is on.
func readSessionParameters(r *tlv.Reader) (SessionParameters, error) {
	var p SessionParameters
	err := readStruct(r, func(r *tlv.Reader, tag uint32) error {
		u16 := func(o *dm.Optional[uint16]) error {
			v, err := dm.GetUint[uint16](r, 16, false)
			*o = dm.Some(v)
			return err
		}
		u32 := func(o *dm.Optional[uint32]) error {
			v, err := dm.GetUint[uint32](r, 32, false)
			*o = dm.Some(v)
			return err
		}
		switch tag {
		case 1:
			return u32(&p.IdleInterval)
		case 2:
			return u32(&p.ActiveInterval)
		case 3:
			return u16(&p.ActiveThreshold)
		case 4:
			return u16(&p.DataModelRevision)
		case 5:
			return u16(&p.InteractionModelRevision)
		case 6:
			return u32(&p.SpecificationVersion)
		case 7:
			return u16(&p.MaxPathsPerInvoke)
		case 8:
			return u16(&p.SupportedTransports)
		case 9:
			return u32(&p.MaxTCPMessageSize)
		}
		return errSkip
	})
	return p, err
}

// EncodeSessionParameters encodes p as an anonymous structure, for tests and tools.
func EncodeSessionParameters(p SessionParameters) ([]byte, error) {
	w := tlv.NewWriter()
	p.write(w, tlv.Anonymous())
	return w.Bytes()
}

// DecodeSessionParameters decodes an anonymous session-parameter-struct.
func DecodeSessionParameters(b []byte) (SessionParameters, error) {
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return SessionParameters{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	p, err := readSessionParameters(r)
	if err == nil && !errors.Is(r.Next(), io.EOF) {
		err = fmt.Errorf("%w: data after the structure", ErrMalformed)
	}
	return p, err
}
