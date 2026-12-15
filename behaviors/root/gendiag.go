package root

import (
	"encoding/binary"
	"time"

	gd "github.com/Domktorymysli/vclu-loom/clusters/generaldiagnostics"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// generalDiagnostics is the General Diagnostics cluster (11.12), mandatory on the Root Node:
// the mandatory attributes, TestEventTrigger without an enable key, TimeSnapshot, BootReason.
type generalDiagnostics struct {
	version
	r       *Root
	info    im.ClusterInfo
	boot    time.Time
	reboots uint16
}

func newGeneralDiagnostics(r *Root) *generalDiagnostics {
	c := &generalDiagnostics{version: newVersion(r.cfg.Rand), r: r, boot: r.cfg.Clock.Now(),
		info: im.ClusterInfo{ID: gd.ID, Revision: gd.Revision}}
	if b, err := get(r.cfg.Store, "gendiag-reboots"); err == nil && len(b) == 2 {
		c.reboots = binary.LittleEndian.Uint16(b)
	}
	for _, a := range gd.Attributes {
		if a.Conformance == "M" {
			c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, m := range gd.Commands {
		if m.Conformance != "M" {
			continue
		}
		if m.Direction == "commandToServer" {
			c.info.Accepted = append(c.info.Accepted, commandInfo(uint32(m.ID), m.Access))
		} else {
			c.info.Generated = append(c.info.Generated, uint32(m.ID))
		}
	}
	for _, e := range gd.Events {
		if e.Conformance == "M" {
			c.info.Events = append(c.info.Events, eventInfo(uint32(e.ID), e.Access))
		}
	}
	return c
}

// started counts this boot in RebootCount (11.12.6.2) and records BootReason (11.12.8.4).
func (c *generalDiagnostics) started() {
	if c.reboots < 0xFFFF {
		c.reboots++
	}
	_ = set(c.r.cfg.Store, "gendiag-reboots", binary.LittleEndian.AppendUint16(nil, c.reboots))
	c.bump()
	for _, e := range gd.Events {
		if e.ID == gd.EventBootReason {
			c.r.logEvent(gd.ID, uint32(e.ID), e.Priority, 0, &gd.BootReasonEvent{BootReason: gd.BootReasonUnspecified})
		}
	}
}

func (c *generalDiagnostics) Info() *im.ClusterInfo { return &c.info }

func (c *generalDiagnostics) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch gd.AttributeID(attr) {
	case gd.AttributeNetworkInterfaces:
		w.StartArray(t)
		for _, n := range c.interfaces() {
			if err := n.EncodeTLV(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
	case gd.AttributeRebootCount:
		w.Uint(t, uint64(c.reboots))
	case gd.AttributeUpTime:
		w.Uint(t, uint64(c.r.cfg.Clock.Now().Sub(c.boot)/time.Second))
	case gd.AttributeTestEventTriggersEnabled:
		w.Bool(t, false) // no enable key is configured
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

// interfaces is Config.NetworkInterfaces, or the Ethernet interface by name only.
func (c *generalDiagnostics) interfaces() []gd.NetworkInterface {
	if c.r.cfg.NetworkInterfaces != nil {
		return c.r.cfg.NetworkInterfaces()
	}
	name := c.r.cfg.Interface
	if name == "" {
		name = "eth0"
	}
	return []gd.NetworkInterface{{Name: name, IsOperational: true, OffPremiseServicesReachableIPv4: dm.Null[bool](),
		OffPremiseServicesReachableIPv6: dm.Null[bool](), HardwareAddress: make([]byte, 6), Type: gd.InterfaceTypeEthernet}}
}

func (c *generalDiagnostics) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error {
	return im.UnsupportedWrite
}

func (c *generalDiagnostics) Invoke(_ *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	switch gd.CommandID(cmd) {
	case gd.CommandTestEventTrigger:
		var req gd.TestEventTriggerRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		return im.Response{}, im.ConstraintError // 11.12.7.1: no enable key matches while triggers are disabled
	case gd.CommandTimeSnapshot:
		var req gd.TimeSnapshotRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		ms := c.r.cfg.Clock.Now().Sub(c.boot).Milliseconds()
		return im.Response{Command: uint32(gd.CommandTimeSnapshotResponse), Fields: &gd.TimeSnapshotResponse{
			SystemTimeMs: dm.SystimeMs(ms), PosixTimeMs: dm.Null[dm.PosixMs]()}}, nil // no synchronized time
	}
	return im.Response{}, im.UnsupportedCommand
}
