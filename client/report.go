package client

import (
	"errors"
	"fmt"

	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// MaxReportBytes bounds the attribute and event data one report (all its chunks) may carry.
const MaxReportBytes = 1 << 20

// entryCost is what one value costs in memory beyond its data, counted against MaxReportBytes.
const entryCost = 128

var (
	// ErrMalformed is a response that does not follow the Interaction Model.
	ErrMalformed = errors.New("client: malformed response")
	// ErrTooLarge is a report over MaxReportBytes.
	ErrTooLarge = errors.New("client: report too large")
)

// AttributeValue is one attribute of a report: data or a status.
type AttributeValue struct {
	Path        im.ConcretePath
	DataVersion dm.Optional[uint32]
	// Data is the value as one anonymous TLV element; a list sent in chunks is joined.
	Data []byte
	// Status is set instead of Data when the attribute could not be read.
	Status *im.StatusIB
	// Appended: Data is an array of items appended to a list this report did not replace.
	Appended bool
}

// Err returns the attribute's status as an error, nil for data.
func (v AttributeValue) Err() error {
	if v.Status == nil {
		return nil
	}
	return v.Status.Err()
}

// Reader returns a reader positioned on the value.
func (v AttributeValue) Reader() (*tlv.Reader, error) {
	if v.Status != nil {
		return nil, v.Status.Err()
	}
	r := tlv.NewReader(v.Data)
	if err := r.Next(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return r, nil
}

// EventValue is one event of a report: data or a status.
type EventValue struct {
	Path     im.ConcreteEventPath
	Number   uint64
	Priority uint8
	// EpochTimestamp and SystemTimestamp as the device sent them (deltas resolved), in ms.
	EpochTimestamp, SystemTimestamp dm.Optional[uint64]
	Data                            []byte // the payload as one anonymous TLV element
	Status                          *im.StatusIB
}

// Reader returns a reader positioned on the event payload.
func (v EventValue) Reader() (*tlv.Reader, error) {
	if v.Status != nil {
		return nil, v.Status.Err()
	}
	r := tlv.NewReader(v.Data)
	if err := r.Next(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return r, nil
}

// Report is what a read or one subscription report delivered.
type Report struct {
	Attributes []AttributeValue
	Events     []EventValue
}

// Attribute returns the first value of a path.
func (r *Report) Attribute(endpoint uint16, cluster, attr uint32) (AttributeValue, bool) {
	for _, v := range r.Attributes {
		if v.Path == (im.ConcretePath{Endpoint: endpoint, Cluster: cluster, Attribute: attr}) {
			return v, true
		}
	}
	return AttributeValue{}, false
}

// assembler joins the chunks of one report: attribute data IBs in order, a list sent as
// ReplaceAll plus AppendItems buffered until its path changes or the report ends
// (connectedhomeip BufferedReadCallback).
type assembler struct {
	out   Report
	size  int
	list  *listBuffer
	event struct{ epoch, system dm.Optional[uint64] } // the last absolute timestamps, for deltas
}

type listBuffer struct {
	path     im.ConcretePath
	version  dm.Optional[uint32]
	w        *tlv.Writer
	appended bool
}

// validAttributeID: a manufacturer prefix of a valid vendor and a suffix in the
// non-global or global range (spec 7.18.2.15 attribute ID ranges).
func validAttributeID(id uint32) bool {
	prefix, suffix := id>>16, id&0xFFFF
	if prefix > 0xFFF4 {
		return false
	}
	return suffix <= 0x4FFF || (suffix >= 0xF000 && suffix <= 0xFFFE)
}

func concrete(p im.AttributePath) (im.ConcretePath, bool) {
	e, ok1 := p.Endpoint.Get()
	c, ok2 := p.Cluster.Get()
	a, ok3 := p.Attribute.Get()
	return im.ConcretePath{Endpoint: e, Cluster: c, Attribute: a}, ok1 && ok2 && ok3
}

func (a *assembler) grow(n int) error {
	a.size += n
	if a.size > MaxReportBytes {
		return ErrTooLarge
	}
	return nil
}

// add takes one chunk.
func (a *assembler) add(rd *im.ReportData) error {
	for _, rep := range rd.AttributeReports {
		if err := a.attribute(rep); err != nil {
			return err
		}
	}
	for _, ev := range rd.EventReports {
		if err := a.eventReport(ev); err != nil {
			return err
		}
	}
	return nil
}

func (a *assembler) attribute(rep im.AttributeReport) error {
	switch {
	case rep.Status != nil:
		p, ok := concrete(rep.Status.Path)
		if !ok {
			return fmt.Errorf("%w: attribute status without a concrete path", ErrMalformed)
		}
		if rep.Status.Status.Status == im.Success || !validAttributeID(p.Attribute) {
			return nil // a status carries failures only (TestReadClientAttributeStatusIBWithSuccess)
		}
		if a.list != nil && a.list.path == p {
			a.list = nil // the status replaces a buffered list (C[2] C|e --> C|e)
		}
		if err := a.flush(); err != nil {
			return err
		}
		st := rep.Status.Status
		a.out.Attributes = append(a.out.Attributes, AttributeValue{Path: p, Status: &st})
		return a.grow(entryCost)
	case rep.Data != nil:
		return a.data(rep.Data)
	}
	return fmt.Errorf("%w: empty attribute report", ErrMalformed)
}

func (a *assembler) data(d *im.AttributeData) error {
	p, ok := concrete(d.Path)
	if !ok {
		return fmt.Errorf("%w: attribute data without a concrete path", ErrMalformed)
	}
	if !validAttributeID(p.Attribute) {
		return nil // skipped (TestReadClientInvalidAttributeId)
	}
	if err := a.grow(len(d.Data)); err != nil {
		return err
	}
	r := tlv.NewReader(d.Data)
	if err := r.Next(); err != nil {
		return fmt.Errorf("%w: attribute data: %w", ErrMalformed, err)
	}
	idx, hasIdx := d.Path.ListIndex.Get()
	if hasIdx {
		if !idx.IsNull() {
			return fmt.Errorf("%w: list index in a report", ErrMalformed) // only append (null) is reported
		}
		if a.list == nil || a.list.path != p {
			if err := a.flush(); err != nil {
				return err
			}
			a.list = &listBuffer{path: p, version: d.DataVersion, w: tlv.NewWriter(), appended: true}
			a.list.w.StartArray(tlv.Anonymous())
		}
		if v, ok := d.DataVersion.Get(); ok {
			a.list.version = dm.Some(v)
		}
		if err := a.list.w.Copy(tlv.Anonymous(), r); err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		return nil
	}
	if a.list != nil && a.list.path == p {
		a.list = nil // a repeated ReplaceAll restarts the list (C[] C[2] --> C[2])
	}
	if err := a.flush(); err != nil {
		return err
	}
	if r.Kind() == tlv.KindArray {
		// A list: buffered, AppendItems may follow; a repeated ReplaceAll restarts it.
		l := &listBuffer{path: p, version: d.DataVersion, w: tlv.NewWriter()}
		l.w.StartArray(tlv.Anonymous())
		if err := r.Enter(); err != nil {
			return fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		for {
			more, err := dm.NextElem(r)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrMalformed, err)
			}
			if !more {
				break
			}
			if err := l.w.Copy(tlv.Anonymous(), r); err != nil {
				return fmt.Errorf("%w: %w", ErrMalformed, err)
			}
		}
		a.list = l
		return nil
	}
	a.out.Attributes = append(a.out.Attributes, AttributeValue{Path: p, DataVersion: d.DataVersion, Data: d.Data})
	return a.grow(entryCost)
}

// flush emits a buffered list.
func (a *assembler) flush() error {
	l := a.list
	if l == nil {
		return nil
	}
	a.list = nil
	l.w.End()
	b, err := l.w.Bytes()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	a.out.Attributes = append(a.out.Attributes, AttributeValue{Path: l.path, DataVersion: l.version, Data: b, Appended: l.appended})
	return nil
}

func (a *assembler) eventReport(ev im.EventReport) error {
	switch {
	case ev.Status != nil:
		p := ev.Status.Path
		e, ok1 := p.Endpoint.Get()
		c, ok2 := p.Cluster.Get()
		id, ok3 := p.Event.Get()
		if !ok1 || !ok2 || !ok3 {
			return fmt.Errorf("%w: event status without a concrete path", ErrMalformed)
		}
		st := ev.Status.Status
		a.out.Events = append(a.out.Events, EventValue{Path: im.ConcreteEventPath{Endpoint: e, Cluster: c, Event: id}, Status: &st})
		return a.grow(entryCost)
	case ev.Data != nil:
		d := ev.Data
		e, ok1 := d.Path.Endpoint.Get()
		c, ok2 := d.Path.Cluster.Get()
		id, ok3 := d.Path.Event.Get()
		if !ok1 || !ok2 || !ok3 {
			return fmt.Errorf("%w: event data without a concrete path", ErrMalformed)
		}
		if err := a.grow(len(d.Data) + entryCost); err != nil {
			return err
		}
		v := EventValue{Path: im.ConcreteEventPath{Endpoint: e, Cluster: c, Event: id}, Number: d.EventNumber,
			Priority: d.Priority, Data: d.Data}
		// Delta timestamps count from the previous event of the report (spec 10.6.9).
		switch {
		case d.EpochTimestamp.Present():
			v.EpochTimestamp = d.EpochTimestamp
		case d.DeltaEpochTimestamp.Present():
			if base, ok := a.event.epoch.Get(); ok {
				v.EpochTimestamp = dm.Some(base + d.DeltaEpochTimestamp.Or(0))
			}
		}
		switch {
		case d.SystemTimestamp.Present():
			v.SystemTimestamp = d.SystemTimestamp
		case d.DeltaSystemTimestamp.Present():
			if base, ok := a.event.system.Get(); ok {
				v.SystemTimestamp = dm.Some(base + d.DeltaSystemTimestamp.Or(0))
			}
		}
		a.event.epoch, a.event.system = v.EpochTimestamp, v.SystemTimestamp
		a.out.Events = append(a.out.Events, v)
		return nil
	}
	return fmt.Errorf("%w: empty event report", ErrMalformed)
}

// finish ends the report.
func (a *assembler) finish() (Report, error) {
	if err := a.flush(); err != nil {
		return Report{}, err
	}
	out := a.out
	*a = assembler{}
	return out, nil
}
