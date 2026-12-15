package root

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"

	bi "github.com/Domktorymysli/vclu-loom/clusters/basicinformation"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Revisions this node reports: those of the data model the clusters are generated from (1.4.2:
// data model 19, 0x01040200 per 11.1.5.22).
const (
	DataModelRevision    = 19
	SpecificationVersion = 0x01040200
)

// CASE sessions and subscriptions per fabric (11.1.5.20 CapabilityMinima, minimum 3 each).
const (
	caseSessionsPerFabric  = 3
	subscriptionsPerFabric = 3
)

// basicInformation is the Basic Information cluster (11.1).
type basicInformation struct {
	version
	r        *Root
	info     im.ClusterInfo
	label    string
	location string
	config   uint32 // ConfigurationVersion (11.1.5.24), persisted, starts at 1
}

func newBasicInformation(r *Root) (*basicInformation, error) {
	c := &basicInformation{version: newVersion(r.cfg.Rand), r: r, location: "XX", config: 1}
	skip := []bi.AttributeID{bi.AttributeManufacturingDate, bi.AttributePartNumber, bi.AttributeProductURL,
		bi.AttributeProductLabel, bi.AttributeLocalConfigDisabled, bi.AttributeReachable, bi.AttributeProductAppearance}
	if r.cfg.Info.SerialNumber == "" {
		skip = append(skip, bi.AttributeSerialNumber)
	}
	c.info = im.ClusterInfo{ID: bi.ID, Revision: bi.Revision}
	for _, a := range bi.Attributes {
		if !slices.Contains(skip, a.ID) {
			c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, e := range bi.Events {
		if e.ID != bi.EventReachableChanged { // Reachable is not supported
			c.info.Events = append(c.info.Events, eventInfo(uint32(e.ID), e.Access))
		}
	}
	if b, err := get(r.cfg.Store, configVersionKey); err == nil && len(b) == 4 {
		c.config = max(binary.LittleEndian.Uint32(b), 1)
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if b, err := get(r.cfg.Store, "basic-label"); err == nil {
		c.label = string(b)
	} else if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if b, err := get(r.cfg.Store, "basic-location"); err == nil {
		c.location = string(b)
	} else if !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	return c, nil
}

func get(s storage.Store, key string) ([]byte, error) {
	if s == nil {
		return nil, storage.ErrNotFound
	}
	return s.Get(key)
}

func set(s storage.Store, key string, v []byte) error {
	if s == nil {
		return nil
	}
	return s.Set(key, v)
}

func (c *basicInformation) Info() *im.ClusterInfo { return &c.info }

func (c *basicInformation) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	in := c.r.cfg.Info
	switch bi.AttributeID(attr) {
	case bi.AttributeDataModelRevision:
		w.Uint(t, DataModelRevision)
	case bi.AttributeVendorName:
		w.String(t, in.VendorName)
	case bi.AttributeVendorID:
		w.Uint(t, uint64(in.VendorID))
	case bi.AttributeProductName:
		w.String(t, in.ProductName)
	case bi.AttributeProductID:
		w.Uint(t, uint64(in.ProductID))
	case bi.AttributeNodeLabel:
		w.String(t, c.label)
	case bi.AttributeLocation:
		w.String(t, c.location)
	case bi.AttributeHardwareVersion:
		w.Uint(t, uint64(in.HardwareVersion))
	case bi.AttributeHardwareVersionString:
		w.String(t, in.HardwareVersionString)
	case bi.AttributeSoftwareVersion:
		w.Uint(t, uint64(in.SoftwareVersion))
	case bi.AttributeSoftwareVersionString:
		w.String(t, in.SoftwareVersionString)
	case bi.AttributeSerialNumber:
		w.String(t, in.SerialNumber)
	case bi.AttributeUniqueID:
		w.String(t, in.UniqueID)
	case bi.AttributeCapabilityMinima:
		m := bi.CapabilityMinimaStruct{CaseSessionsPerFabric: caseSessionsPerFabric, SubscriptionsPerFabric: subscriptionsPerFabric}
		return m.EncodeTLV(w, t)
	case bi.AttributeSpecificationVersion:
		w.Uint(t, SpecificationVersion)
	case bi.AttributeMaxPathsPerInvoke:
		w.Uint(t, im.MaxPathsPerInvoke)
	case bi.AttributeConfigurationVersion:
		w.Uint(t, uint64(c.config))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (c *basicInformation) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	v, err := r.String()
	if err != nil {
		return im.InvalidDataType
	}
	switch bi.AttributeID(attr) {
	case bi.AttributeNodeLabel: // 11.1.5.6: max 32
		if len(v) > 32 {
			return im.ConstraintError
		}
		if err := set(c.r.cfg.Store, "basic-label", []byte(v)); err != nil {
			return err
		}
		c.label = v
	case bi.AttributeLocation: // 11.1.5.7: ISO 3166-1 alpha-2, two characters
		if len(v) != 2 {
			return im.ConstraintError
		}
		if err := c.setLocation(v); err != nil {
			return err
		}
	default:
		return im.UnsupportedWrite
	}
	c.bump()
	return nil
}

func (c *basicInformation) setLocation(v string) error {
	if err := set(c.r.cfg.Store, "basic-location", []byte(v)); err != nil {
		return err
	}
	c.location = v
	return nil
}

func (c *basicInformation) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

const configVersionKey = "basic-configversion"

// ConfigurationChanged increases ConfigurationVersion (9.2.11), e.g. after the set of
// bridged devices changed (9.12.6); it is persisted first, so the value never goes back.
func (r *Root) ConfigurationChanged() error {
	c := r.basic
	if c.config == math.MaxUint32 {
		return nil
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], c.config+1)
	if err := set(r.cfg.Store, configVersionKey, b[:]); err != nil {
		return err
	}
	c.config++
	c.bump()
	return nil
}

// ConfigurationVersion returns the Basic Information ConfigurationVersion.
func (r *Root) ConfigurationVersion() uint32 { return r.basic.config }

func basicEvent(id bi.EventID) (cluster, event uint32, prio string) {
	for _, e := range bi.Events {
		if e.ID == id {
			return bi.ID, uint32(id), e.Priority
		}
	}
	return bi.ID, uint32(id), ""
}

// StartUp records the StartUp event (11.1.6.1), counts the boot and records BootReason
// (11.12.8.4); the node calls it once booted.
func (r *Root) StartUp() {
	c, e, p := basicEvent(bi.EventStartUp)
	r.logEvent(c, e, p, 0, &bi.StartUpEvent{SoftwareVersion: r.cfg.Info.SoftwareVersion})
	r.diag.started()
}

// ShutDown records the ShutDown event (11.1.6.2) before an orderly shutdown.
func (r *Root) ShutDown() {
	c, e, p := basicEvent(bi.EventShutDown)
	r.logEvent(c, e, p, 0, &bi.ShutDownEvent{})
}

// leave records the Leave event (11.1.6.3) of a fabric about to be removed.
func (r *Root) leave(index uint8) {
	c, e, p := basicEvent(bi.EventLeave)
	r.logEvent(c, e, p, 0, &bi.LeaveEvent{FabricIndex: dm.FabricIndex(index)})
}
