package im

import (
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Protocol opcodes of the Interaction Model (10.2.1).
const (
	OpStatusResponse    uint8 = 0x01
	OpReadRequest       uint8 = 0x02
	OpSubscribeRequest  uint8 = 0x03
	OpSubscribeResponse uint8 = 0x04
	OpReportData        uint8 = 0x05
	OpWriteRequest      uint8 = 0x06
	OpWriteResponse     uint8 = 0x07
	OpInvokeRequest     uint8 = 0x08
	OpInvokeResponse    uint8 = 0x09
	OpTimedRequest      uint8 = 0x0A
)

// Messages of spec 10.7. Encode writes the message with InteractionModelRevision;
// the Decode functions accept a missing revision and ignore unknown context tags (10.2.2).

// StatusResponse is StatusResponseMessage (10.7.1).
type StatusResponse struct{ Status Status }

func (m StatusResponse) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.Uint(tlv.Context(0), uint64(m.Status))
		return nil
	})
}

func DecodeStatusResponse(b []byte) (StatusResponse, error) {
	var m StatusResponse
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		if tag == 0 {
			v, err := getU8(r)
			m.Status, have = Status(v), true
			return err
		}
		return nil
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return m, err
}

// ReadRequest is ReadRequestMessage (10.7.2).
type ReadRequest struct {
	AttributeRequests  []AttributePath
	EventRequests      []EventPath
	EventFilters       []EventFilter
	FabricFiltered     bool
	DataVersionFilters []DataVersionFilter
}

func (m ReadRequest) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		m.encodeRequests(w, 0, 1, 2, 4)
		w.Bool(tlv.Context(3), m.FabricFiltered)
		return nil
	})
}

func (m ReadRequest) encodeRequests(w *tlv.Writer, attrs, events, filters, versions uint8) {
	if m.AttributeRequests != nil {
		w.StartArray(tlv.Context(attrs))
		for _, p := range m.AttributeRequests {
			p.Encode(w, tlv.Anonymous())
		}
		w.End()
	}
	if m.EventRequests != nil {
		w.StartArray(tlv.Context(events))
		for _, p := range m.EventRequests {
			p.Encode(w, tlv.Anonymous())
		}
		w.End()
	}
	if m.EventFilters != nil {
		w.StartArray(tlv.Context(filters))
		for _, f := range m.EventFilters {
			f.Encode(w, tlv.Anonymous())
		}
		w.End()
	}
	if m.DataVersionFilters != nil {
		w.StartArray(tlv.Context(versions))
		for _, f := range m.DataVersionFilters {
			f.Encode(w, tlv.Anonymous())
		}
		w.End()
	}
}

// decodeRequests reads the request arrays shared by Read and Subscribe; absent arrays are empty.
func (m *ReadRequest) decodeRequest(tag, attrs, events, filters, versions uint8, r *tlv.Reader) error {
	switch tag {
	case attrs:
		m.AttributeRequests = []AttributePath{}
		return array(r, func() error {
			var p AttributePath
			err := p.decode(r)
			m.AttributeRequests = append(m.AttributeRequests, p)
			return err
		})
	case events:
		m.EventRequests = []EventPath{}
		return array(r, func() error {
			var p EventPath
			err := p.decode(r)
			m.EventRequests = append(m.EventRequests, p)
			return err
		})
	case filters:
		m.EventFilters = []EventFilter{}
		return array(r, func() error {
			var f EventFilter
			err := f.decode(r)
			m.EventFilters = append(m.EventFilters, f)
			return err
		})
	case versions:
		m.DataVersionFilters = []DataVersionFilter{}
		return array(r, func() error {
			var f DataVersionFilter
			err := f.decode(r)
			m.DataVersionFilters = append(m.DataVersionFilters, f)
			return err
		})
	}
	return nil
}

func DecodeReadRequest(b []byte) (ReadRequest, error) {
	var m ReadRequest
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		if tag == 3 {
			v, err := getBool(r)
			m.FabricFiltered, have = v, true
			return err
		}
		return m.decodeRequest(tag, 0, 1, 2, 4, r)
	})
	if err == nil && !have {
		err = ErrMalformed // FabricFiltered is mandatory (10.7.2)
	}
	return m, err
}

// SubscribeRequest is SubscribeRequestMessage (10.7.4); codec only, subscriptions are not served yet.
type SubscribeRequest struct {
	KeepSubscriptions  bool
	MinIntervalFloor   uint16
	MaxIntervalCeiling uint16
	ReadRequest        // AttributeRequests, EventRequests, EventFilters, FabricFiltered, DataVersionFilters
}

func (m SubscribeRequest) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.Bool(tlv.Context(0), m.KeepSubscriptions)
		w.Uint(tlv.Context(1), uint64(m.MinIntervalFloor))
		w.Uint(tlv.Context(2), uint64(m.MaxIntervalCeiling))
		m.encodeRequests(w, 3, 4, 5, 8)
		w.Bool(tlv.Context(7), m.FabricFiltered)
		return nil
	})
}

func DecodeSubscribeRequest(b []byte) (SubscribeRequest, error) {
	var m SubscribeRequest
	var have uint8
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		var err error
		switch tag {
		case 0:
			have |= 1
			m.KeepSubscriptions, err = getBool(r)
		case 1:
			have |= 2
			m.MinIntervalFloor, err = getU16(r)
		case 2:
			have |= 4
			m.MaxIntervalCeiling, err = getU16(r)
		case 7:
			have |= 8
			m.FabricFiltered, err = getBool(r)
		default:
			err = m.decodeRequest(tag, 3, 4, 5, 8, r)
		}
		return err
	})
	if err == nil && have != 15 {
		err = ErrMalformed
	}
	return m, err
}

// SubscribeResponse is SubscribeResponseMessage (10.7.5).
type SubscribeResponse struct {
	SubscriptionID uint32
	MaxInterval    uint16
}

func (m SubscribeResponse) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.Uint(tlv.Context(0), uint64(m.SubscriptionID))
		w.Uint(tlv.Context(2), uint64(m.MaxInterval))
		return nil
	})
}

func DecodeSubscribeResponse(b []byte) (SubscribeResponse, error) {
	var m SubscribeResponse
	var have uint8
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		var err error
		switch tag {
		case 0:
			have |= 1
			m.SubscriptionID, err = getU32(r)
		case 2:
			have |= 2
			m.MaxInterval, err = getU16(r)
		}
		return err
	})
	if err == nil && have != 3 {
		err = ErrMalformed
	}
	return m, err
}

// ReportData is ReportDataMessage (10.7.3). Empty report lists are omitted when encoding.
type ReportData struct {
	SubscriptionID   dm.Optional[uint32]
	AttributeReports []AttributeReport
	EventReports     []EventReport
	MoreChunked      bool
	SuppressResponse bool
}

func (m ReportData) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		putOptU32(w, 0, m.SubscriptionID)
		if len(m.AttributeReports) > 0 {
			w.StartArray(tlv.Context(1))
			for _, a := range m.AttributeReports {
				if err := a.Encode(w, tlv.Anonymous()); err != nil {
					return err
				}
			}
			w.End()
		}
		if len(m.EventReports) > 0 {
			w.StartArray(tlv.Context(2))
			for _, e := range m.EventReports {
				if err := e.Encode(w, tlv.Anonymous()); err != nil {
					return err
				}
			}
			w.End()
		}
		if m.MoreChunked {
			w.Bool(tlv.Context(3), true)
		}
		if m.SuppressResponse {
			w.Bool(tlv.Context(4), true)
		}
		return nil
	})
}

func DecodeReportData(b []byte) (ReportData, error) {
	var m ReportData
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		var err error
		switch tag {
		case 0:
			return optU32(r, &m.SubscriptionID)
		case 1:
			return array(r, func() error {
				var a AttributeReport
				err := a.decode(r)
				m.AttributeReports = append(m.AttributeReports, a)
				return err
			})
		case 2:
			return array(r, func() error {
				var e EventReport
				err := e.decode(r)
				m.EventReports = append(m.EventReports, e)
				return err
			})
		case 3:
			m.MoreChunked, err = getBool(r)
		case 4:
			m.SuppressResponse, err = getBool(r)
		}
		return err
	})
	return m, err
}

// WriteRequest is WriteRequestMessage (10.7.6).
type WriteRequest struct {
	SuppressResponse bool
	TimedRequest     bool
	WriteRequests    []AttributeData
	MoreChunked      bool
}

func (m WriteRequest) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		if m.SuppressResponse {
			w.Bool(tlv.Context(0), true)
		}
		w.Bool(tlv.Context(1), m.TimedRequest)
		w.StartArray(tlv.Context(2))
		for _, d := range m.WriteRequests {
			if err := d.Encode(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
		if m.MoreChunked {
			w.Bool(tlv.Context(3), true)
		}
		return nil
	})
}

// DecodeWriteRequest decodes a WriteRequestMessage. A missing TimedRequest is
// false, as connectedhomeip reads it since IM revision 14 (TestMessageDef RequestFlags).
func DecodeWriteRequest(b []byte) (WriteRequest, error) {
	var m WriteRequest
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		var err error
		switch tag {
		case 0:
			m.SuppressResponse, err = getBool(r)
		case 1:
			m.TimedRequest, err = getBool(r)
		case 2:
			have = true
			err = array(r, func() error {
				var d AttributeData
				err := d.decode(r)
				m.WriteRequests = append(m.WriteRequests, d)
				return err
			})
		case 3:
			m.MoreChunked, err = getBool(r)
		}
		return err
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return m, err
}

// WriteResponse is WriteResponseMessage (10.7.7).
type WriteResponse struct {
	WriteResponses []AttributeStatus
}

func (m WriteResponse) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.StartArray(tlv.Context(0))
		for _, s := range m.WriteResponses {
			s.Encode(w, tlv.Anonymous())
		}
		w.End()
		return nil
	})
}

func DecodeWriteResponse(b []byte) (WriteResponse, error) {
	var m WriteResponse
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		if tag != 0 {
			return nil
		}
		have = true
		return array(r, func() error {
			var s AttributeStatus
			err := s.decode(r)
			m.WriteResponses = append(m.WriteResponses, s)
			return err
		})
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return m, err
}

// TimedRequest is TimedRequestMessage (10.7.8); Timeout in milliseconds.
type TimedRequest struct{ Timeout uint16 }

func (m TimedRequest) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.Uint(tlv.Context(0), uint64(m.Timeout))
		return nil
	})
}

func DecodeTimedRequest(b []byte) (TimedRequest, error) {
	var m TimedRequest
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		if tag == 0 {
			v, err := getU16(r)
			m.Timeout, have = v, true
			return err
		}
		return nil
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return m, err
}

// InvokeRequest is InvokeRequestMessage (10.7.9).
type InvokeRequest struct {
	SuppressResponse bool
	TimedRequest     bool
	InvokeRequests   []CommandData
}

func (m InvokeRequest) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.Bool(tlv.Context(0), m.SuppressResponse)
		w.Bool(tlv.Context(1), m.TimedRequest)
		w.StartArray(tlv.Context(2))
		for _, c := range m.InvokeRequests {
			if err := c.Encode(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
		return nil
	})
}

// DecodeInvokeRequest decodes an InvokeRequestMessage; missing SuppressResponse
// and TimedRequest are false (as DecodeWriteRequest).
func DecodeInvokeRequest(b []byte) (InvokeRequest, error) {
	var m InvokeRequest
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		var err error
		switch tag {
		case 0:
			m.SuppressResponse, err = getBool(r)
		case 1:
			m.TimedRequest, err = getBool(r)
		case 2:
			have = true
			err = array(r, func() error {
				var c CommandData
				err := c.decode(r)
				m.InvokeRequests = append(m.InvokeRequests, c)
				return err
			})
		}
		return err
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return m, err
}

// InvokeResponse is InvokeResponseMessage (10.7.10).
type InvokeResponse struct {
	SuppressResponse bool
	InvokeResponses  []InvokeResponseIB
	MoreChunked      bool
}

func (m InvokeResponse) Encode() ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		w.Bool(tlv.Context(0), m.SuppressResponse)
		w.StartArray(tlv.Context(1))
		for _, i := range m.InvokeResponses {
			if err := i.Encode(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
		if m.MoreChunked {
			w.Bool(tlv.Context(2), true)
		}
		return nil
	})
}

func DecodeInvokeResponse(b []byte) (InvokeResponse, error) {
	var m InvokeResponse
	have := false
	err := decodeMessage(b, func(tag uint8, r *tlv.Reader) error {
		var err error
		switch tag {
		case 0:
			m.SuppressResponse, err = getBool(r)
		case 1:
			have = true
			err = array(r, func() error {
				var i InvokeResponseIB
				err := i.decode(r)
				m.InvokeResponses = append(m.InvokeResponses, i)
				return err
			})
		case 2:
			m.MoreChunked, err = getBool(r)
		}
		return err
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return m, err
}
