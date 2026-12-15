package root

import (
	"errors"
	"io"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	acl "github.com/Domktorymysli/vclu-loom/clusters/accesscontrol"
	ac "github.com/Domktorymysli/vclu-loom/clusters/administratorcommissioning"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	gk "github.com/Domktorymysli/vclu-loom/clusters/groupkeymanagement"
	nc "github.com/Domktorymysli/vclu-loom/clusters/networkcommissioning"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// RootNodeDeviceType is the Root Node device type (Device Library 2.1) and its revision.
const (
	RootNodeDeviceType = 0x0016
	RootNodeRevision   = 3
)

// descriptorCluster is the Descriptor cluster (9.5) of endpoint 0.
type descriptorCluster struct {
	version
	r    *Root
	info im.ClusterInfo
}

func newDescriptor(r *Root) *descriptorCluster {
	c := &descriptorCluster{version: newVersion(r.cfg.Rand), r: r, info: im.ClusterInfo{ID: desc.ID, Revision: desc.Revision}}
	for _, a := range desc.Attributes {
		if a.ID <= desc.AttributePartsList {
			c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	return c
}

func (c *descriptorCluster) Info() *im.ClusterInfo { return &c.info }

func (c *descriptorCluster) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	w.StartArray(t)
	switch desc.AttributeID(attr) {
	case desc.AttributeDeviceTypeList:
		d := desc.DeviceTypeStruct{DeviceType: RootNodeDeviceType, Revision: RootNodeRevision}
		if err := d.EncodeTLV(w, tlv.Anonymous()); err != nil {
			return err
		}
	case desc.AttributeServerList:
		for _, cl := range c.r.Clusters() {
			w.Uint(tlv.Anonymous(), uint64(cl.Info().ID))
		}
	case desc.AttributeClientList:
	case desc.AttributePartsList:
		if c.r.cfg.Parts != nil {
			for _, e := range c.r.cfg.Parts() {
				w.Uint(tlv.Anonymous(), uint64(e))
			}
		}
	default:
		return im.UnsupportedAttribute
	}
	w.End()
	return w.Err()
}

func (c *descriptorCluster) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error {
	return im.UnsupportedWrite
}

func (c *descriptorCluster) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

// networkCommissioning is a Network Commissioning instance with the Ethernet feature (11.9).
type networkCommissioning struct {
	version
	r       *Root
	info    im.ClusterInfo
	enabled bool
}

func newNetworkCommissioning(r *Root) *networkCommissioning {
	c := &networkCommissioning{version: newVersion(r.cfg.Rand), r: r, enabled: true,
		info: im.ClusterInfo{ID: nc.ID, Revision: nc.Revision, FeatureMap: uint32(nc.FeatureEthernetNetworkInterface)}}
	for _, a := range nc.Attributes {
		switch a.ID {
		case nc.AttributeMaxNetworks, nc.AttributeNetworks, nc.AttributeInterfaceEnabled, nc.AttributeLastNetworkingStatus,
			nc.AttributeLastNetworkID, nc.AttributeLastConnectErrorValue:
			c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	return c
}

func (c *networkCommissioning) Info() *im.ClusterInfo { return &c.info }

func (c *networkCommissioning) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch nc.AttributeID(attr) {
	case nc.AttributeMaxNetworks:
		w.Uint(t, 1)
	case nc.AttributeNetworks: // 11.9.6.2: the Ethernet interface, connected
		w.StartArray(t)
		n := nc.NetworkInfoStruct{NetworkID: []byte(c.r.cfg.Interface), Connected: true}
		if len(n.NetworkID) == 0 {
			n.NetworkID = []byte("eth0")
		}
		if len(n.NetworkID) > 32 {
			n.NetworkID = n.NetworkID[:32]
		}
		if err := n.EncodeTLV(w, tlv.Anonymous()); err != nil {
			return err
		}
		w.End()
	case nc.AttributeInterfaceEnabled:
		w.Bool(t, c.enabled)
	case nc.AttributeLastNetworkingStatus, nc.AttributeLastNetworkID, nc.AttributeLastConnectErrorValue:
		w.Null(t) // no network was ever configured through the cluster
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (c *networkCommissioning) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if nc.AttributeID(attr) != nc.AttributeInterfaceEnabled {
		return im.UnsupportedWrite
	}
	v, err := r.Bool()
	if err != nil {
		return im.InvalidDataType
	}
	c.enabled = v // the host owns the interface; the value is only kept
	c.bump()
	return nil
}

func (c *networkCommissioning) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

// accessControl is the Access Control cluster (9.10) over the node's access.Table.
type accessControl struct {
	version
	r    *Root
	info im.ClusterInfo
}

func newAccessControl(r *Root) *accessControl {
	c := &accessControl{version: newVersion(r.cfg.Rand), r: r, info: im.ClusterInfo{ID: acl.ID, Revision: acl.Revision}}
	for _, a := range acl.Attributes {
		switch a.ID {
		case acl.AttributeACL, acl.AttributeSubjectsPerAccessControlEntry, acl.AttributeTargetsPerAccessControlEntry,
			acl.AttributeAccessControlEntriesPerFabric:
			c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, e := range acl.Events {
		if e.ID == acl.EventAccessControlEntryChanged { // the others need EXTS or MNGD
			c.info.Events = append(c.info.Events, eventInfo(uint32(e.ID), e.Access))
		}
	}
	prev := r.cfg.ACL.OnChange
	r.cfg.ACL.OnChange = func(f uint8) {
		c.bump()
		if prev != nil {
			prev(f)
		}
	}
	return c
}

func (c *accessControl) Info() *im.ClusterInfo { return &c.info }

func (c *accessControl) Read(ctx *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	subjects, targets, entries := c.r.cfg.ACL.Limits()
	switch acl.AttributeID(attr) {
	case acl.AttributeACL:
		w.StartArray(t)
		for _, e := range c.r.cfg.ACL.Entries() {
			if e.FabricIndex != ctx.Fabric() {
				if !ctx.FabricFiltered {
					onlyIndex(w, e.FabricIndex) // every field but the index is fabric-sensitive
				}
				continue
			}
			s := e.ToStruct()
			if err := s.EncodeTLV(w, tlv.Anonymous()); err != nil {
				return err
			}
		}
		w.End()
	case acl.AttributeSubjectsPerAccessControlEntry:
		w.Uint(t, uint64(subjects))
	case acl.AttributeTargetsPerAccessControlEntry:
		w.Uint(t, uint64(targets))
	case acl.AttributeAccessControlEntriesPerFabric:
		w.Uint(t, uint64(entries))
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

// Write replaces the accessing fabric's entries or appends one (9.10.6.1, 10.6.4.3.1).
func (c *accessControl) Write(ctx *im.Context, attr uint32, op im.ListOp, r *tlv.Reader) error {
	if acl.AttributeID(attr) != acl.AttributeACL {
		return im.UnsupportedWrite
	}
	decode := func() (access.Entry, error) {
		var s acl.AccessControlEntryStruct
		if err := s.DecodeTLV(r); errors.Is(err, dm.ErrRange) {
			return access.Entry{}, im.ConstraintError // a value outside its type, as CHIP's IsValid
		} else if err != nil {
			return access.Entry{}, im.InvalidDataType
		}
		return access.FromStruct(s, ctx.Fabric()), nil // the fabric is the accessing one (7.13)
	}
	tableErr := func(err error) error {
		if errors.Is(err, access.ErrFull) {
			return im.ResourceExhausted
		}
		if errors.Is(err, access.ErrInvalidEntry) {
			return im.ConstraintError
		}
		return err
	}
	before := c.r.cfg.ACL.Fabric(ctx.Fabric())
	if op == im.Append {
		e, err := decode()
		if err != nil {
			return err
		}
		if _, err := c.r.cfg.ACL.Create(e); err != nil {
			return tableErr(err)
		}
		if after := c.r.cfg.ACL.Fabric(ctx.Fabric()); len(after) > len(before) {
			c.logChange(ctx, ctx.Fabric(), acl.ChangeTypeAdded, after[len(after)-1]) // CHIP AppendItem: CreateEntry only
		}
		return nil
	}
	if r.Kind() != tlv.KindArray {
		return im.InvalidDataType
	}
	if err := r.Enter(); err != nil {
		return im.InvalidDataType
	}
	var es []access.Entry
	for r.Next() == nil {
		e, err := decode()
		if err != nil {
			return err
		}
		es = append(es, e)
	}
	if err := c.r.cfg.ACL.Replace(ctx.Fabric(), es); err != nil {
		return tableErr(err)
	}
	c.changed(ctx, before)
	return nil
}

// changed records AccessControlEntryChanged events (9.10.9.1) for a list replace of the accessing
// fabric's entries, by position as CHIP: Changed where both lists have an entry, then Added, then Removed.
func (c *accessControl) changed(ctx *im.Context, before []access.Entry) {
	after := c.r.cfg.ACL.Fabric(ctx.Fabric())
	for i, e := range after {
		if i < len(before) {
			c.logChange(ctx, ctx.Fabric(), acl.ChangeTypeChanged, e)
		} else {
			c.logChange(ctx, ctx.Fabric(), acl.ChangeTypeAdded, e)
		}
	}
	for i := len(before) - 1; i >= len(after); i-- {
		c.logChange(ctx, ctx.Fabric(), acl.ChangeTypeRemoved, before[i])
	}
}

// logChange records one AccessControlEntryChanged event of fabric, made by the subject of ctx.
func (c *accessControl) logChange(ctx *im.Context, fabric uint8, t acl.ChangeTypeEnum, e access.Entry) {
	ev := acl.AccessControlEntryChangedEvent{FabricIndex: dm.FabricIndex(fabric), ChangeType: t, LatestValue: dm.NonNull(e.ToStruct())}
	if ctx.Subject.AuthMode == access.CASE {
		ev.AdminNodeID = dm.NonNull(dm.NodeID(ctx.Subject.Subject))
	} else {
		ev.AdminPasscodeID = dm.NonNull[uint16](0) // 9.10.9.1: PASE, passcode ID 0
	}
	for _, m := range acl.Events {
		if m.ID == acl.EventAccessControlEntryChanged {
			c.r.logEvent(acl.ID, uint32(m.ID), m.Priority, fabric, &ev)
		}
	}
}

func (c *accessControl) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, im.UnsupportedCommand
}

// adminCommissioning is the Administrator Commissioning cluster (11.19) with the Basic feature.
type adminCommissioning struct {
	version
	r      *Root
	info   im.ClusterInfo
	status ac.CommissioningWindowStatusEnum
	fabric uint8
	vendor uint16
}

// Commissioning timeout bounds (11.19.8.1, 5.4.2.3: 3 to 15 minutes).
const (
	minWindow = 180 * time.Second
	maxWindow = 900 * time.Second
)

func newAdminCommissioning(r *Root) *adminCommissioning {
	c := &adminCommissioning{version: newVersion(r.cfg.Rand), r: r,
		info: im.ClusterInfo{ID: ac.ID, Revision: ac.Revision, FeatureMap: uint32(ac.FeatureBasic)}}
	for _, a := range ac.Attributes {
		c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
	}
	for _, m := range ac.Commands {
		c.info.Accepted = append(c.info.Accepted, commandInfo(uint32(m.ID), m.Access))
	}
	return c
}

// WindowClosed tells the cluster the window closed (timeout, commissioning, exhausted attempts).
func (r *Root) WindowClosed() {
	c := r.admin
	if c.status != ac.CommissioningWindowStatusWindowNotOpen || c.fabric != 0 {
		c.status, c.fabric, c.vendor = ac.CommissioningWindowStatusWindowNotOpen, 0, 0
		c.bump()
	}
}

// fabricRemoved nulls AdminFabricIndex of a removed fabric (11.19.7.2); AdminVendorId stays, as CHIP.
func (c *adminCommissioning) fabricRemoved(index uint8) {
	if c.fabric == index {
		c.fabric = 0
		c.bump()
	}
}

func (c *adminCommissioning) Info() *im.ClusterInfo { return &c.info }

func (c *adminCommissioning) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch ac.AttributeID(attr) {
	case ac.AttributeWindowStatus:
		w.Uint(t, uint64(c.status))
	case ac.AttributeAdminFabricIndex:
		if c.fabric == 0 {
			w.Null(t)
		} else {
			w.Uint(t, uint64(c.fabric))
		}
	case ac.AttributeAdminVendorId:
		if c.status == ac.CommissioningWindowStatusWindowNotOpen {
			w.Null(t)
		} else {
			w.Uint(t, uint64(c.vendor))
		}
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (c *adminCommissioning) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error {
	return im.UnsupportedWrite
}

func busy(code ac.StatusCodeEnum) error {
	return im.ClusterStatus{Status: im.Failure, Cluster: uint8(code)}
}

func (c *adminCommissioning) opened(ctx *im.Context, s ac.CommissioningWindowStatusEnum) {
	c.status, c.fabric, c.vendor = s, ctx.Fabric(), 0
	if f := c.r.cfg.Fabrics.Get(ctx.Fabric()); f != nil {
		c.vendor = f.VendorID()
	}
	c.bump()
}

func (c *adminCommissioning) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	w := c.r.cfg.Window
	switch ac.CommandID(cmd) {
	case ac.CommandOpenCommissioningWindow: // 11.19.8.1
		var req ac.OpenCommissioningWindowRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		timeout := time.Duration(req.CommissioningTimeout) * time.Second
		if timeout < minWindow || timeout > maxWindow || req.Discriminator > 0xFFF {
			return im.Response{}, im.InvalidCommand
		}
		if w == nil || w.IsOpen() || c.r.FailSafe.Armed() {
			return im.Response{}, busy(ac.StatusCodeBusy)
		}
		if len(req.PAKEPasscodeVerifier) != 32+65 || len(req.Salt) < securechannel.MinSaltSize || len(req.Salt) > securechannel.MaxSaltSize ||
			req.Iterations < mcrypto.PBKDFIterationsMin || req.Iterations > mcrypto.PBKDFIterationsMax {
			return im.Response{}, busy(ac.StatusCodePAKEParameterError)
		}
		v := securechannel.PasscodeVerifier{W0: req.PAKEPasscodeVerifier[:32], L: req.PAKEPasscodeVerifier[32:],
			Iterations: req.Iterations, Salt: req.Salt}
		if err := w.OpenEnhanced(timeout, v, req.Discriminator); err != nil {
			return im.Response{}, busy(ac.StatusCodePAKEParameterError)
		}
		c.opened(ctx, ac.CommissioningWindowStatusEnhancedWindowOpen)
		return im.Response{}, nil
	case ac.CommandOpenBasicCommissioningWindow: // 11.19.8.2
		var req ac.OpenBasicCommissioningWindowRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		timeout := time.Duration(req.CommissioningTimeout) * time.Second
		if timeout < minWindow || timeout > maxWindow {
			return im.Response{}, im.InvalidCommand
		}
		if w == nil || w.IsOpen() || c.r.FailSafe.Armed() {
			return im.Response{}, busy(ac.StatusCodeBusy)
		}
		if err := w.OpenBasic(timeout); err != nil {
			return im.Response{}, busy(ac.StatusCodeBusy)
		}
		c.opened(ctx, ac.CommissioningWindowStatusBasicWindowOpen)
		return im.Response{}, nil
	case ac.CommandRevokeCommissioning: // 11.19.8.3
		var req ac.RevokeCommissioningRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		if w == nil || !w.IsOpen() {
			return im.Response{}, busy(ac.StatusCodeWindowNotOpen)
		}
		w.Close()
		c.r.WindowClosed()
		ctx.After(c.r.FailSafe.Expire)
		return im.Response{}, nil
	}
	return im.Response{}, im.UnsupportedCommand
}

// groupKeyManagement is Group Key Management (11.2) holding only the IPK (key set 0).
type groupKeyManagement struct {
	version
	r    *Root
	info im.ClusterInfo
}

func newGroupKeyManagement(r *Root) *groupKeyManagement {
	c := &groupKeyManagement{version: newVersion(r.cfg.Rand), r: r, info: im.ClusterInfo{ID: gk.ID, Revision: gk.Revision}}
	for _, a := range gk.Attributes {
		c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
	}
	for _, m := range gk.Commands {
		if m.Direction == "commandToServer" {
			c.info.Accepted = append(c.info.Accepted, commandInfo(uint32(m.ID), m.Access))
		} else {
			c.info.Generated = append(c.info.Generated, uint32(m.ID))
		}
	}
	return c
}

func (c *groupKeyManagement) Info() *im.ClusterInfo { return &c.info }

func (c *groupKeyManagement) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch gk.AttributeID(attr) {
	case gk.AttributeGroupKeyMap, gk.AttributeGroupTable:
		w.StartArray(t) // no groups yet
		w.End()
	case gk.AttributeMaxGroupsPerFabric:
		w.Uint(t, 0)
	case gk.AttributeMaxGroupKeysPerFabric:
		w.Uint(t, 1) // the IPK (11.2.6.4: at least 1)
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (c *groupKeyManagement) Write(_ *im.Context, attr uint32, op im.ListOp, r *tlv.Reader) error {
	if gk.AttributeID(attr) != gk.AttributeGroupKeyMap {
		return im.UnsupportedWrite
	}
	if op == im.Replace && r.Kind() == tlv.KindArray {
		if err := r.Enter(); err == nil && errors.Is(r.Next(), io.EOF) {
			return nil // an empty map is what we hold
		}
	}
	return im.ResourceExhausted // no group keys besides the IPK
}

func (c *groupKeyManagement) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	f := c.r.cfg.Fabrics.Get(ctx.Fabric())
	switch gk.CommandID(cmd) {
	case gk.CommandKeySetWrite: // 11.2.7.1: key set 0 is the IPK, set by AddNOC
		var req gk.KeySetWriteRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		return im.Response{}, im.ResourceExhausted
	case gk.CommandKeySetRead: // 11.2.7.2: keys are never returned
		var req gk.KeySetReadRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		if req.GroupKeySetID != 0 || f == nil {
			return im.Response{}, im.NotFound
		}
		ks := gk.GroupKeySetStruct{GroupKeySetID: 0, GroupKeySecurityPolicy: gk.GroupKeySecurityPolicyTrustFirst,
			EpochKey0: dm.Null[[]byte](), EpochStartTime0: dm.NonNull[dm.EpochUs](0),
			EpochKey1: dm.Null[[]byte](), EpochStartTime1: dm.Null[dm.EpochUs](),
			EpochKey2: dm.Null[[]byte](), EpochStartTime2: dm.Null[dm.EpochUs]()}
		return im.Response{Command: uint32(gk.CommandKeySetReadResponse), Fields: &gk.KeySetReadResponse{GroupKeySet: ks}}, nil
	case gk.CommandKeySetRemove: // 11.2.7.4: key set 0 cannot be removed
		var req gk.KeySetRemoveRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		if req.GroupKeySetID == 0 {
			return im.Response{}, im.InvalidCommand
		}
		return im.Response{}, im.NotFound
	case gk.CommandKeySetReadAllIndices: // 11.2.7.5
		var req gk.KeySetReadAllIndicesRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		ids := []uint16{}
		if f != nil {
			ids = append(ids, 0)
		}
		return im.Response{Command: uint32(gk.CommandKeySetReadAllIndicesResponse),
			Fields: &gk.KeySetReadAllIndicesResponse{GroupKeySetIDs: ids}}, nil
	}
	return im.Response{}, im.UnsupportedCommand
}
