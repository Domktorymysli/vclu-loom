package endpoint

import (
	"slices"

	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// DeviceType is an entry of the Descriptor DeviceTypeList (9.5.5.1).
type DeviceType struct {
	ID       uint32
	Revision uint16
}

// Device types from the Device Library (connectedhomeip data_model/1.4.2/device_types).
var (
	OnOffLight    = DeviceType{0x0100, 3}
	DimmableLight = DeviceType{0x0101, 3}
)

// Endpoint is an application endpoint: device types and cluster servers, with
// its Descriptor added in front. A leaf endpoint: PartsList is empty.
type Endpoint struct {
	ID      uint16
	Types   []DeviceType
	Env     *Env
	servers []im.Cluster
	desc    *Descriptor
}

// New composes an endpoint; servers are listed in the given order after the Descriptor.
func New(env *Env, types []DeviceType, servers ...im.Cluster) *Endpoint {
	e := &Endpoint{ID: env.Endpoint, Env: env, Types: slices.Clone(types), servers: servers}
	e.desc = NewDescriptor(env, func() []DeviceType { return e.Types }, e.Clusters, nil)
	return e
}

// Clusters returns the Descriptor and the servers, in ascending cluster ID order.
func (e *Endpoint) Clusters() []im.Cluster {
	out := append([]im.Cluster{e.desc}, e.servers...)
	slices.SortStableFunc(out, func(a, b im.Cluster) int { return int(a.Info().ID) - int(b.Info().ID) })
	return out
}

// Stop stops the servers (timers, pending writes flushed) and closes the Env:
// nothing of the endpoint runs or reaches the application afterwards.
func (e *Endpoint) Stop() {
	for _, c := range e.servers {
		if s, ok := c.(interface{ Stop() }); ok {
			s.Stop()
		}
	}
	e.Env.Close()
}

// HasDeviceType reports whether dt is in the DeviceTypeList (ACL device type targets, 9.10.5.6).
func (e *Endpoint) HasDeviceType(dt uint32) bool {
	return slices.ContainsFunc(e.Types, func(t DeviceType) bool { return t.ID == dt })
}

// Descriptor is the Descriptor cluster (9.5) of an endpoint.
type Descriptor struct {
	Base
	info    im.ClusterInfo
	types   func() []DeviceType
	servers func() []im.Cluster
	parts   func() []uint16
}

// NewDescriptor serves DeviceTypeList, ServerList, ClientList (empty) and PartsList.
func NewDescriptor(env *Env, types func() []DeviceType, servers func() []im.Cluster, parts func() []uint16) *Descriptor {
	d := &Descriptor{Base: NewBase(env, desc.ID), types: types, servers: servers, parts: parts,
		info: im.ClusterInfo{ID: desc.ID, Revision: desc.Revision}}
	for _, a := range desc.Attributes {
		if a.ID <= desc.AttributePartsList {
			d.info.Attributes = append(d.info.Attributes, AttributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	return d
}

func (d *Descriptor) Info() *im.ClusterInfo { return &d.info }

func (d *Descriptor) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	w.StartArray(t)
	switch desc.AttributeID(attr) {
	case desc.AttributeDeviceTypeList:
		for _, dt := range d.types() {
			s := desc.DeviceTypeStruct{DeviceType: dm.DevtypeID(dt.ID), Revision: dt.Revision}
			if err := s.EncodeTLV(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
	case desc.AttributeServerList:
		for _, c := range d.servers() {
			w.Uint(tlv.Anonymous(), uint64(c.Info().ID))
		}
	case desc.AttributeClientList:
	case desc.AttributePartsList:
		if d.parts != nil {
			for _, p := range d.parts() {
				w.Uint(tlv.Anonymous(), uint64(p))
			}
		}
	default:
		return im.UnsupportedAttribute
	}
	w.End()
	return w.Err()
}

func (d *Descriptor) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error {
	return im.UnsupportedWrite
}

func (d *Descriptor) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}
