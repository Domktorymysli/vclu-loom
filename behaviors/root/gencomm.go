package root

import (
	"time"

	gc "github.com/Domktorymysli/vclu-loom/clusters/generalcommissioning"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// generalCommissioning is the General Commissioning cluster (11.10) without the TC feature.
type generalCommissioning struct {
	version
	r          *Root
	info       im.ClusterInfo
	breadcrumb uint64
	regulatory gc.RegulatoryLocationTypeEnum
}

func newGeneralCommissioning(r *Root) *generalCommissioning {
	c := &generalCommissioning{version: newVersion(r.cfg.Rand), r: r, regulatory: gc.RegulatoryLocationTypeIndoorOutdoor}
	if b, err := get(r.cfg.Store, "gencomm-regulatory"); err == nil && len(b) == 1 && b[0] <= 2 {
		c.regulatory = gc.RegulatoryLocationTypeEnum(b[0])
	}
	c.info = im.ClusterInfo{ID: gc.ID, Revision: gc.Revision}
	for _, a := range gc.Attributes {
		if a.ID <= gc.AttributeSupportsConcurrentConnection {
			c.info.Attributes = append(c.info.Attributes, attributeInfo(uint32(a.ID), a.Type, a.Access, a.Quality))
		}
	}
	for _, m := range gc.Commands {
		switch m.ID {
		case gc.CommandArmFailSafe, gc.CommandSetRegulatoryConfig, gc.CommandCommissioningComplete:
			if m.Direction == "commandToServer" {
				c.info.Accepted = append(c.info.Accepted, commandInfo(uint32(m.ID), m.Access))
			}
		}
	}
	c.info.Generated = []uint32{uint32(gc.CommandArmFailSafeResponse), uint32(gc.CommandSetRegulatoryConfigResponse),
		uint32(gc.CommandCommissioningCompleteResponse)}
	return c
}

func (c *generalCommissioning) Info() *im.ClusterInfo { return &c.info }

func (c *generalCommissioning) Read(_ *im.Context, attr uint32, w *tlv.Writer, t tlv.Tag) error {
	switch gc.AttributeID(attr) {
	case gc.AttributeBreadcrumb:
		w.Uint(t, c.breadcrumb)
	case gc.AttributeBasicCommissioningInfo:
		v := gc.BasicCommissioningInfo{FailSafeExpiryLengthSeconds: uint16(DefaultFailSafeExpiry / time.Second),
			MaxCumulativeFailsafeSeconds: uint16(MaxCumulativeFailSafe / time.Second)}
		return v.EncodeTLV(w, t)
	case gc.AttributeRegulatoryConfig:
		w.Uint(t, uint64(c.regulatory))
	case gc.AttributeLocationCapability:
		w.Uint(t, uint64(gc.RegulatoryLocationTypeIndoorOutdoor))
	case gc.AttributeSupportsConcurrentConnection:
		w.Bool(t, true)
	default:
		return im.UnsupportedAttribute
	}
	return w.Err()
}

func (c *generalCommissioning) Write(_ *im.Context, attr uint32, _ im.ListOp, r *tlv.Reader) error {
	if gc.AttributeID(attr) != gc.AttributeBreadcrumb {
		return im.UnsupportedWrite
	}
	v, err := r.Uint()
	if err != nil {
		return im.InvalidDataType
	}
	c.breadcrumb = v
	c.bump()
	return nil
}

func (c *generalCommissioning) setBreadcrumb(v uint64) {
	if c.breadcrumb != v {
		c.breadcrumb = v
		c.bump()
	}
}

func (c *generalCommissioning) Invoke(ctx *im.Context, cmd uint32, r *tlv.Reader) (im.Response, error) {
	fs := c.r.FailSafe
	switch gc.CommandID(cmd) {
	case gc.CommandArmFailSafe: // 11.10.7.2
		var req gc.ArmFailSafeRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		resp := &gc.ArmFailSafeResponse{ErrorCode: gc.CommissioningErrorOK}
		res := im.Response{Command: uint32(gc.CommandArmFailSafeResponse), Fields: resp}
		overCASE := ctx.Session != nil && ctx.Session.Kind() == session.CASE
		windowOpen := c.r.cfg.Window != nil && c.r.cfg.Window.IsOpen()
		switch {
		case !fs.Armed() && windowOpen && overCASE:
			resp.ErrorCode = gc.CommissioningErrorBusyWithOtherAdmin
			return res, nil
		case req.ExpiryLengthSeconds == 0 && !fs.Armed():
		case req.ExpiryLengthSeconds == 0 && fs.ArmedFor(ctx.Fabric()):
			ctx.After(fs.Expire) // the cleanup closes PASE sessions: answer first
		case req.ExpiryLengthSeconds != 0 && (!fs.Armed() || fs.ArmedFor(ctx.Fabric())):
			_ = fs.Arm(ctx.Fabric(), time.Duration(req.ExpiryLengthSeconds)*time.Second)
		default:
			resp.ErrorCode = gc.CommissioningErrorBusyWithOtherAdmin
			return res, nil
		}
		c.setBreadcrumb(req.Breadcrumb)
		return res, nil

	case gc.CommandSetRegulatoryConfig: // 11.10.7.4
		var req gc.SetRegulatoryConfigRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		if len(req.CountryCode) != 2 {
			return im.Response{}, im.ConstraintError
		}
		if req.NewRegulatoryConfig > gc.RegulatoryLocationTypeIndoorOutdoor { // as CHIP: a response, not a status
			return im.Response{Command: uint32(gc.CommandSetRegulatoryConfigResponse),
				Fields: &gc.SetRegulatoryConfigResponse{ErrorCode: gc.CommissioningErrorValueOutsideRange}}, nil
		}
		if err := c.r.basic.setLocation(req.CountryCode); err != nil {
			return im.Response{}, err
		}
		c.r.basic.bump()
		if err := set(c.r.cfg.Store, "gencomm-regulatory", []byte{byte(req.NewRegulatoryConfig)}); err != nil {
			return im.Response{}, err
		}
		c.regulatory = req.NewRegulatoryConfig // LocationCapability is IndoorOutdoor: any value is taken
		c.setBreadcrumb(req.Breadcrumb)
		c.bump()
		return im.Response{Command: uint32(gc.CommandSetRegulatoryConfigResponse),
			Fields: &gc.SetRegulatoryConfigResponse{ErrorCode: gc.CommissioningErrorOK}}, nil

	case gc.CommandCommissioningComplete: // 11.10.7.6
		var req gc.CommissioningCompleteRequest
		if err := im.DecodeFields(r, &req); err != nil {
			return im.Response{}, err
		}
		resp := &gc.CommissioningCompleteResponse{ErrorCode: gc.CommissioningErrorOK}
		res := im.Response{Command: uint32(gc.CommandCommissioningCompleteResponse), Fields: resp}
		switch {
		case !fs.Armed():
			resp.ErrorCode = gc.CommissioningErrorNoFailSafe
		case ctx.Session == nil || ctx.Session.Kind() != session.CASE || !fs.ArmedFor(ctx.Fabric()):
			resp.ErrorCode = gc.CommissioningErrorInvalidAuthentication
		}
		if resp.ErrorCode != gc.CommissioningErrorOK {
			return res, nil
		}
		f := c.r.cfg.Fabrics.Pending()
		if f != nil {
			if err := c.r.cfg.Fabrics.Commit(); err != nil {
				return im.Response{}, err
			}
		}
		fs.Disarm()                // 1
		c.r.pending = pendingOps{} // the CSR key and root are spent
		if c.r.cfg.Window != nil { // 2
			c.r.cfg.Window.Close()
		}
		ctx.After(func() { c.r.cfg.Sessions.ClosePASE() }) // 3, 4
		c.setBreadcrumb(0)                                 // 5
		c.r.opCreds.bump()
		if f != nil && c.r.OnCommissioned != nil {
			c.r.OnCommissioned(f)
		}
		return res, nil
	}
	return im.Response{}, im.UnsupportedCommand
}
