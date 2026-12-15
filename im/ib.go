package im

import (
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Information blocks of spec 10.6. Each has Encode (with a tag) and decode
// (from a Reader positioned on it); absent optional fields are dm.Optional.

// StatusIB is 10.6.17.
type StatusIB struct {
	Status        Status
	ClusterStatus dm.Optional[uint8]
}

func (s StatusIB) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	w.Uint(tlv.Context(0), uint64(s.Status))
	if v, ok := s.ClusterStatus.Get(); ok {
		w.Uint(tlv.Context(1), uint64(v))
	}
	w.End()
}

func (s *StatusIB) decode(r *tlv.Reader) error {
	*s = StatusIB{}
	have := false
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			v, err := getU8(r)
			s.Status, have = Status(v), true
			return err
		case 1:
			v, err := getU8(r)
			s.ClusterStatus = some(v)
			return err
		}
		return nil
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return err
}

// Err returns the status as an error: nil for SUCCESS, also with a cluster status.
func (s StatusIB) Err() error {
	if s.Status == Success {
		return nil
	}
	if c, ok := s.ClusterStatus.Get(); ok {
		return ClusterStatus{Status: s.Status, Cluster: c}
	}
	return s.Status
}

// AttributePath is AttributePathIB, a TLV list (10.6.2).
type AttributePath struct {
	EnableTagCompression dm.Optional[bool]
	Node                 dm.Optional[uint64]
	Endpoint             dm.Optional[uint16]
	Cluster              dm.Optional[uint32]
	Attribute            dm.Optional[uint32]
	ListIndex            dm.Optional[dm.Nullable[uint16]] // null: append (10.6.4.3.1)
	WildcardPathFlags    dm.Optional[uint32]
	WildcardFilterConfig dm.Optional[uint32] // WildcardFilterConfigurationVersion
}

func (p AttributePath) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartList(t)
	if v, ok := p.EnableTagCompression.Get(); ok {
		w.Bool(tlv.Context(0), v)
	}
	putOptU64(w, 1, p.Node)
	putOptU16(w, 2, p.Endpoint)
	putOptU32(w, 3, p.Cluster)
	putOptU32(w, 4, p.Attribute)
	if li, ok := p.ListIndex.Get(); ok {
		if v, ok := li.Get(); ok {
			w.Uint(tlv.Context(5), uint64(v))
		} else {
			w.Null(tlv.Context(5))
		}
	}
	putOptU32(w, 6, p.WildcardPathFlags)
	putOptU32(w, 7, p.WildcardFilterConfig)
	w.End()
}

func (p *AttributePath) decode(r *tlv.Reader) error {
	*p = AttributePath{}
	return fields(r, tlv.KindList, func(tag uint8) error {
		switch tag {
		case 0:
			v, err := getBool(r)
			p.EnableTagCompression = some(v)
			return err
		case 1:
			return optU64(r, &p.Node)
		case 2:
			return optU16(r, &p.Endpoint)
		case 3:
			return optU32(r, &p.Cluster)
		case 4:
			return optU32(r, &p.Attribute)
		case 5:
			if r.Kind() == tlv.KindNull {
				p.ListIndex = some(dm.Null[uint16]())
				return nil
			}
			v, err := getU16(r)
			p.ListIndex = some(dm.NonNull(v))
			return err
		case 6:
			return optU32(r, &p.WildcardPathFlags)
		case 7:
			return optU32(r, &p.WildcardFilterConfig)
		}
		return nil
	})
}

// ClusterPath is ClusterPathIB, a TLV list (10.6.7).
type ClusterPath struct {
	Node     dm.Optional[uint64]
	Endpoint dm.Optional[uint16]
	Cluster  dm.Optional[uint32]
}

func (p ClusterPath) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartList(t)
	putOptU64(w, 0, p.Node)
	putOptU16(w, 1, p.Endpoint)
	putOptU32(w, 2, p.Cluster)
	w.End()
}

func (p *ClusterPath) decode(r *tlv.Reader) error {
	*p = ClusterPath{}
	return fields(r, tlv.KindList, func(tag uint8) error {
		switch tag {
		case 0:
			return optU64(r, &p.Node)
		case 1:
			return optU16(r, &p.Endpoint)
		case 2:
			return optU32(r, &p.Cluster)
		}
		return nil
	})
}

// DataVersionFilter is DataVersionFilterIB (10.6.3).
type DataVersionFilter struct {
	Path        ClusterPath
	DataVersion uint32
}

func (f DataVersionFilter) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	f.Path.Encode(w, tlv.Context(0))
	w.Uint(tlv.Context(1), uint64(f.DataVersion))
	w.End()
}

func (f *DataVersionFilter) decode(r *tlv.Reader) error {
	*f = DataVersionFilter{}
	var have uint8
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			have |= 1
			return f.Path.decode(r)
		case 1:
			have |= 2
			v, err := getU32(r)
			f.DataVersion = v
			return err
		}
		return nil
	})
	if err == nil && have != 3 {
		err = ErrMalformed
	}
	return err
}

// EventFilter is EventFilterIB (10.6.6).
type EventFilter struct {
	Node     dm.Optional[uint64]
	EventMin uint64
}

func (f EventFilter) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	putOptU64(w, 0, f.Node)
	w.Uint(tlv.Context(1), f.EventMin)
	w.End()
}

func (f *EventFilter) decode(r *tlv.Reader) error {
	*f = EventFilter{}
	have := false
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			return optU64(r, &f.Node)
		case 1:
			v, err := getU64(r)
			f.EventMin, have = v, true
			return err
		}
		return nil
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return err
}

// EventPath is EventPathIB, a TLV list (10.6.8).
type EventPath struct {
	Node     dm.Optional[uint64]
	Endpoint dm.Optional[uint16]
	Cluster  dm.Optional[uint32]
	Event    dm.Optional[uint32]
	IsUrgent dm.Optional[bool]
}

func (p EventPath) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartList(t)
	putOptU64(w, 0, p.Node)
	putOptU16(w, 1, p.Endpoint)
	putOptU32(w, 2, p.Cluster)
	putOptU32(w, 3, p.Event)
	if v, ok := p.IsUrgent.Get(); ok {
		w.Bool(tlv.Context(4), v)
	}
	w.End()
}

func (p *EventPath) decode(r *tlv.Reader) error {
	*p = EventPath{}
	return fields(r, tlv.KindList, func(tag uint8) error {
		switch tag {
		case 0:
			return optU64(r, &p.Node)
		case 1:
			return optU16(r, &p.Endpoint)
		case 2:
			return optU32(r, &p.Cluster)
		case 3:
			return optU32(r, &p.Event)
		case 4:
			v, err := getBool(r)
			p.IsUrgent = some(v)
			return err
		}
		return nil
	})
}

// CommandPath is CommandPathIB, a TLV list (10.6.11).
type CommandPath struct {
	Endpoint dm.Optional[uint16]
	Cluster  dm.Optional[uint32]
	Command  dm.Optional[uint32]
}

// Concrete returns a CommandPath with all three fields present.
func Concrete(endpoint uint16, cluster, command uint32) CommandPath {
	return CommandPath{Endpoint: some(endpoint), Cluster: some(cluster), Command: some(command)}
}

func (p CommandPath) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartList(t)
	putOptU16(w, 0, p.Endpoint)
	putOptU32(w, 1, p.Cluster)
	putOptU32(w, 2, p.Command)
	w.End()
}

func (p *CommandPath) decode(r *tlv.Reader) error {
	*p = CommandPath{}
	return fields(r, tlv.KindList, func(tag uint8) error {
		switch tag {
		case 0:
			return optU16(r, &p.Endpoint)
		case 1:
			return optU32(r, &p.Cluster)
		case 2:
			return optU32(r, &p.Command)
		}
		return nil
	})
}

// AttributeData is AttributeDataIB (10.6.4); Data is the value as one anonymous-tag TLV element.
type AttributeData struct {
	DataVersion dm.Optional[uint32]
	Path        AttributePath
	Data        []byte
}

func (d AttributeData) Encode(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	putOptU32(w, 0, d.DataVersion)
	d.Path.Encode(w, tlv.Context(1))
	if err := putElement(w, tlv.Context(2), d.Data); err != nil {
		return err
	}
	w.End()
	return w.Err()
}

func (d *AttributeData) decode(r *tlv.Reader) error {
	*d = AttributeData{}
	var have uint8
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		var err error
		switch tag {
		case 0:
			return optU32(r, &d.DataVersion)
		case 1:
			have |= 1
			return d.Path.decode(r)
		case 2:
			have |= 2
			d.Data, err = element(r)
		}
		return err
	})
	if err == nil && have != 3 {
		err = ErrMalformed
	}
	return err
}

// AttributeStatus is AttributeStatusIB (10.6.16).
type AttributeStatus struct {
	Path   AttributePath
	Status StatusIB
}

func (s AttributeStatus) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	s.Path.Encode(w, tlv.Context(0))
	s.Status.Encode(w, tlv.Context(1))
	w.End()
}

func (s *AttributeStatus) decode(r *tlv.Reader) error {
	*s = AttributeStatus{}
	var have uint8
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			have |= 1
			return s.Path.decode(r)
		case 1:
			have |= 2
			return s.Status.decode(r)
		}
		return nil
	})
	if err == nil && have != 3 {
		err = ErrMalformed
	}
	return err
}

// AttributeReport is AttributeReportIB (10.6.5): exactly one of Status and Data.
type AttributeReport struct {
	Status *AttributeStatus
	Data   *AttributeData
}

func (a AttributeReport) Encode(w *tlv.Writer, t tlv.Tag) error {
	if (a.Status == nil) == (a.Data == nil) {
		return ErrMalformed
	}
	w.StartStruct(t)
	if a.Status != nil {
		a.Status.Encode(w, tlv.Context(0))
	} else if err := a.Data.Encode(w, tlv.Context(1)); err != nil {
		return err
	}
	w.End()
	return w.Err()
}

func (a *AttributeReport) decode(r *tlv.Reader) error {
	*a = AttributeReport{}
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			a.Status = new(AttributeStatus)
			return a.Status.decode(r)
		case 1:
			a.Data = new(AttributeData)
			return a.Data.decode(r)
		}
		return nil
	})
	if err == nil && (a.Status == nil) == (a.Data == nil) {
		err = ErrMalformed
	}
	return err
}

// EventData is EventDataIB (10.6.9); Data is the event payload as one anonymous-tag element.
type EventData struct {
	Path                 EventPath
	EventNumber          uint64
	Priority             uint8
	EpochTimestamp       dm.Optional[uint64]
	SystemTimestamp      dm.Optional[uint64]
	DeltaEpochTimestamp  dm.Optional[uint64]
	DeltaSystemTimestamp dm.Optional[uint64]
	Data                 []byte
}

func (d EventData) Encode(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	d.Path.Encode(w, tlv.Context(0))
	w.Uint(tlv.Context(1), d.EventNumber)
	w.Uint(tlv.Context(2), uint64(d.Priority))
	putOptU64(w, 3, d.EpochTimestamp)
	putOptU64(w, 4, d.SystemTimestamp)
	putOptU64(w, 5, d.DeltaEpochTimestamp)
	putOptU64(w, 6, d.DeltaSystemTimestamp)
	if err := putElement(w, tlv.Context(7), d.Data); err != nil {
		return err
	}
	w.End()
	return w.Err()
}

func (d *EventData) decode(r *tlv.Reader) error {
	*d = EventData{}
	var have uint8
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		var err error
		switch tag {
		case 0:
			have |= 1
			return d.Path.decode(r)
		case 1:
			// EventNumber MAY be omitted in compressed reports (10.7.3.1).
			d.EventNumber, err = getU64(r)
		case 2:
			have |= 2
			d.Priority, err = getU8(r)
		case 3:
			return optU64(r, &d.EpochTimestamp)
		case 4:
			return optU64(r, &d.SystemTimestamp)
		case 5:
			return optU64(r, &d.DeltaEpochTimestamp)
		case 6:
			return optU64(r, &d.DeltaSystemTimestamp)
		case 7:
			have |= 4
			d.Data, err = element(r)
		}
		return err
	})
	if err == nil && have != 7 {
		err = ErrMalformed
	}
	return err
}

// EventStatus is EventStatusIB (10.6.15).
type EventStatus struct {
	Path   EventPath
	Status StatusIB
}

func (s EventStatus) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	s.Path.Encode(w, tlv.Context(0))
	s.Status.Encode(w, tlv.Context(1))
	w.End()
}

func (s *EventStatus) decode(r *tlv.Reader) error {
	*s = EventStatus{}
	var have uint8
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			have |= 1
			return s.Path.decode(r)
		case 1:
			have |= 2
			return s.Status.decode(r)
		}
		return nil
	})
	if err == nil && have != 3 {
		err = ErrMalformed
	}
	return err
}

// EventReport is EventReportIB (10.6.10): exactly one of Status and Data.
type EventReport struct {
	Status *EventStatus
	Data   *EventData
}

func (e EventReport) Encode(w *tlv.Writer, t tlv.Tag) error {
	if (e.Status == nil) == (e.Data == nil) {
		return ErrMalformed
	}
	w.StartStruct(t)
	if e.Status != nil {
		e.Status.Encode(w, tlv.Context(0))
	} else if err := e.Data.Encode(w, tlv.Context(1)); err != nil {
		return err
	}
	w.End()
	return w.Err()
}

func (e *EventReport) decode(r *tlv.Reader) error {
	*e = EventReport{}
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			e.Status = new(EventStatus)
			return e.Status.decode(r)
		case 1:
			e.Data = new(EventData)
			return e.Data.decode(r)
		}
		return nil
	})
	if err == nil && (e.Status == nil) == (e.Data == nil) {
		err = ErrMalformed
	}
	return err
}

// CommandData is CommandDataIB (10.6.12); Fields is the argument structure as
// an anonymous-tag element, nil when absent.
type CommandData struct {
	Path   CommandPath
	Fields []byte
	Ref    dm.Optional[uint16]
}

func (c CommandData) Encode(w *tlv.Writer, t tlv.Tag) error {
	w.StartStruct(t)
	c.Path.Encode(w, tlv.Context(0))
	if c.Fields != nil {
		if err := putElement(w, tlv.Context(1), c.Fields); err != nil {
			return err
		}
	}
	putOptU16(w, 2, c.Ref)
	w.End()
	return w.Err()
}

func (c *CommandData) decode(r *tlv.Reader) error {
	*c = CommandData{}
	have := false
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		var err error
		switch tag {
		case 0:
			have = true
			return c.Path.decode(r)
		case 1:
			if r.Kind() != tlv.KindStruct {
				return ErrMalformed // the arguments are a structure (10.6.12.1)
			}
			c.Fields, err = element(r)
		case 2:
			return optU16(r, &c.Ref)
		}
		return err
	})
	if err == nil && !have {
		err = ErrMalformed
	}
	return err
}

// CommandStatus is CommandStatusIB (10.6.14).
type CommandStatus struct {
	Path   CommandPath
	Status StatusIB
	Ref    dm.Optional[uint16]
}

func (s CommandStatus) Encode(w *tlv.Writer, t tlv.Tag) {
	w.StartStruct(t)
	s.Path.Encode(w, tlv.Context(0))
	s.Status.Encode(w, tlv.Context(1))
	putOptU16(w, 2, s.Ref)
	w.End()
}

func (s *CommandStatus) decode(r *tlv.Reader) error {
	*s = CommandStatus{}
	var have uint8
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			have |= 1
			return s.Path.decode(r)
		case 1:
			have |= 2
			return s.Status.decode(r)
		case 2:
			return optU16(r, &s.Ref)
		}
		return nil
	})
	if err == nil && have != 3 {
		err = ErrMalformed
	}
	return err
}

// InvokeResponseIB is 10.6.13: exactly one of Command and Status.
type InvokeResponseIB struct {
	Command *CommandData
	Status  *CommandStatus
}

func (i InvokeResponseIB) Encode(w *tlv.Writer, t tlv.Tag) error {
	if (i.Command == nil) == (i.Status == nil) {
		return ErrMalformed
	}
	w.StartStruct(t)
	if i.Command != nil {
		if err := i.Command.Encode(w, tlv.Context(0)); err != nil {
			return err
		}
	} else {
		i.Status.Encode(w, tlv.Context(1))
	}
	w.End()
	return w.Err()
}

func (i *InvokeResponseIB) decode(r *tlv.Reader) error {
	*i = InvokeResponseIB{}
	err := fields(r, tlv.KindStruct, func(tag uint8) error {
		switch tag {
		case 0:
			i.Command = new(CommandData)
			return i.Command.decode(r)
		case 1:
			i.Status = new(CommandStatus)
			return i.Status.decode(r)
		}
		return nil
	})
	if err == nil && (i.Command == nil) == (i.Status == nil) {
		err = ErrMalformed
	}
	return err
}
