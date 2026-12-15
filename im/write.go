package im

import (
	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// validWrite applies Valid Write Attribute Paths: cluster and attribute present
// (10.6.4.2), ListIndex absent or null (10.6.4.3.1), no tag compression.
func validWrite(p AttributePath) bool {
	if !p.Cluster.Present() || !p.Attribute.Present() || p.EnableTagCompression.Or(false) {
		return false
	}
	if li, ok := p.ListIndex.Get(); ok && !li.IsNull() {
		return false
	}
	return true
}

// Write answers a Write Request (8.7.3) with the AttributeStatusIBs of the
// WriteResponse. A non-nil error is a Status for a StatusResponse instead.
func (s *Server) Write(ctx *Context, req WriteRequest) (WriteResponse, error) {
	for _, d := range req.WriteRequests {
		if !validWrite(d.Path) {
			return WriteResponse{}, InvalidAction
		}
	}
	var resp WriteResponse
	for _, d := range req.WriteRequests {
		c, a := d.Path.Cluster.Or(0), d.Path.Attribute.Or(0)
		if e, ok := d.Path.Endpoint.Get(); ok {
			if st := s.writeOne(ctx, e, c, a, d, true); st != nil {
				resp.WriteResponses = append(resp.WriteResponses, *st)
			}
			continue
		}
		for _, e := range s.cfg.Model.Endpoints() { // wildcard endpoint (8.7.3.2 step 2.c)
			if st := s.writeOne(ctx, e, c, a, d, false); st != nil {
				resp.WriteResponses = append(resp.WriteResponses, *st)
			}
		}
	}
	return resp, nil
}

// writeOne processes one path; for an expanded wildcard path failures are discarded.
func (s *Server) writeOne(ctx *Context, e uint16, c, a uint32, d AttributeData, concrete bool) *AttributeStatus {
	path := ConcretePath{e, c, a}.ib()
	path.ListIndex = d.Path.ListIndex
	status := func(st StatusIB) *AttributeStatus {
		if !concrete && st.Status != Success {
			return nil
		}
		return &AttributeStatus{Path: path, Status: st}
	}
	fail := func(st Status) *AttributeStatus { return status(StatusIB{Status: st}) }
	if concrete && !s.writeAllowed(ctx, ConcretePath{e, c, a}, access.View) {
		return fail(UnsupportedAccess)
	}
	cl, epOK := findCluster(s.cfg.Model, e, c)
	switch {
	case !epOK:
		return fail(UnsupportedEndpoint)
	case cl == nil:
		return fail(UnsupportedCluster)
	}
	attr, ok := cl.Info().attribute(a)
	switch {
	case !ok:
		return fail(UnsupportedAttribute)
	case attr.Write == 0:
		return fail(UnsupportedWrite)
	case !s.writeAllowed(ctx, ConcretePath{e, c, a}, attr.Write):
		return fail(UnsupportedAccess)
	case attr.Timed && !ctx.Timed:
		return fail(NeedsTimedInteraction)
	case attr.FabricScoped && ctx.Fabric() == 0:
		path.ListIndex = AttributePath{}.ListIndex // only the path to the attribute (8.7.3.2 step 2.b.v)
		return fail(UnsupportedAccess)
	}
	if v, ok := d.DataVersion.Get(); ok && v != cl.DataVersion() {
		return fail(DataVersionMismatch)
	}
	op := Replace
	if d.Path.ListIndex.Present() {
		if !attr.List {
			return fail(InvalidAction) // list index on a non-list attribute
		}
		op = Append
	}
	r := tlv.NewReader(d.Data)
	if err := r.Next(); err != nil {
		return fail(InvalidDataType)
	}
	return status(StatusOf(cl.Write(ctx, a, op, r)))
}

// writeAllowed checks access once per path and privilege for the whole Write transaction.
func (s *Server) writeAllowed(ctx *Context, p ConcretePath, priv access.Privilege) bool {
	if ctx.writeACL == nil {
		ctx.writeACL = map[aclKey]bool{}
	}
	k := aclKey{p, priv}
	if v, ok := ctx.writeACL[k]; ok {
		return v
	}
	v := s.allowed(ctx, p.Endpoint, p.Cluster, priv)
	ctx.writeACL[k] = v
	return v
}
