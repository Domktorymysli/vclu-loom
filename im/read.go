package im

import (
	"errors"
	"io"
	"slices"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// MaxPayload is the largest Interaction Model payload in one message: 1232 bytes
// of UDP payload over IPv6 (4.4.4), less an 8-byte secure unicast message header,
// a 10-byte protocol header with acknowledgement and the 16-byte MIC.
const MaxPayload = 1232 - 8 - 10 - 16

// reportOverhead bounds a ReportDataMessage around its AttributeReports array:
// structure, array tag and end, MoreChunked, SuppressResponse, revision, end.
const reportOverhead = 1 + 2 + 1 + 2 + 2 + 3 + 1

// maxReportIB is the largest report IB that fits a message alone, with a SubscriptionId
// (6 bytes) and an EventReports array tag and end (3) beside it.
const maxReportIB = MaxPayload - reportOverhead - 3 - 6

// ConcretePath is an existent attribute path (8.2.1.2).
type ConcretePath struct {
	Endpoint  uint16
	Cluster   uint32
	Attribute uint32
}

func (p ConcretePath) ib() AttributePath {
	return AttributePath{Endpoint: some(p.Endpoint), Cluster: some(p.Cluster), Attribute: some(p.Attribute)}
}

// Server answers Interaction Model requests from a data model.
type Server struct {
	cfg       Config
	subs      []*subscription
	seq       uint64
	versions  map[ConcretePath]uint32 // data versions at the last check, while there are subscriptions
	inflight  map[*session.Secure]int // Report transactions in flight per session
	inflightN int
	invokes   []*invocation // invokes waiting for deferred commands
}

// validRead applies Valid Read Attribute Paths (8.9.2.6): no list index, and a
// specific attribute under a wildcard cluster must be global.
func validRead(p AttributePath) bool {
	if p.ListIndex.Present() || p.EnableTagCompression.Or(false) {
		return false
	}
	a, ok := p.Attribute.Get()
	return !ok || p.Cluster.Present() || isGlobal(a)
}

// ExpandAttributePath is Request Path Expansion (8.2.1.6) of a read path: a
// concrete path is returned as is (existence is checked later), a wildcard one
// becomes every existent path it covers, in endpoint, cluster, attribute order.
func ExpandAttributePath(m DataModel, p AttributePath) []ConcretePath {
	e, hasE := p.Endpoint.Get()
	c, hasC := p.Cluster.Get()
	a, hasA := p.Attribute.Get()
	if hasE && hasC && hasA {
		return []ConcretePath{{e, c, a}}
	}
	var out []ConcretePath
	for _, ep := range m.Endpoints() {
		if hasE && ep != e {
			continue
		}
		for _, cl := range m.Clusters(ep) {
			info := cl.Info()
			if hasC && info.ID != c {
				continue
			}
			for _, id := range info.attributeIDs() {
				if hasA && id != a {
					continue
				}
				out = append(out, ConcretePath{ep, info.ID, id})
			}
		}
	}
	return out
}

func (s *Server) allowed(ctx *Context, endpoint uint16, cluster uint32, p access.Privilege) bool {
	return s.cfg.Access(ctx.Subject, access.RequestPath{Endpoint: endpoint, Cluster: cluster}, p)
}

// MaxReadPaths caps the attribute paths, the event paths and the DataVersionFilters
// of one Read; past it the Read gets PATHS_EXHAUSTED (8.2.5.3 step 4.a). Spec 2.11.2.1
// guarantees 9 paths per Read (CHIP kMinSupportedPathsPerReadRequest, InteractionModelEngine.h:115).
const MaxReadPaths = 32

// Read starts answering a Read Request (8.4.3.2): the Report produces the
// ReportDataMessages one at a time. A non-nil error is a Status for a StatusResponse instead.
func (s *Server) Read(ctx *Context, req ReadRequest) (*Report, error) {
	ctx.FabricFiltered = req.FabricFiltered
	if len(req.AttributeRequests) > MaxReadPaths || len(req.EventRequests) > MaxReadPaths || len(req.DataVersionFilters) > MaxReadPaths {
		return nil, PathsExhausted
	}
	for _, p := range req.AttributeRequests {
		if !validRead(p) {
			return nil, InvalidAction
		}
	}
	for _, p := range req.EventRequests {
		if !ValidEventPath(p) {
			return nil, InvalidAction // Valid Event Paths (8.9.3)
		}
	}
	rep := &Report{s: s, ctx: ctx, req: req}
	statuses, kept, err := s.eventPaths(ctx, req.EventRequests)
	if err != nil {
		return nil, err
	}
	if err := rep.addEvents(statuses, kept, eventMin(ctx, req.EventFilters)); err != nil {
		return nil, err
	}
	return rep, nil
}

// Report produces the ReportDataMessages of a Read lazily: it holds one request
// path's expansion and the reports of one concrete path, never the whole answer.
type Report struct {
	s        *Server
	ctx      *Context
	req      ReadRequest
	path     int            // next request path
	cur      []ConcretePath // the rest of the current path's expansion
	concrete bool
	queue    [][]byte // attribute reports made and not yet sent
	events   [][]byte // event reports: statuses, then records (bounded by the event store)
	done     bool

	// subscription reports
	subID      dm.Optional[uint32]
	subscribe  bool                    // SuppressResponse is never set (8.4.3.3 step 4.b)
	changes    bool                    // a change report: paths outside dirty and C attributes are left out
	dirty      func(ConcretePath) bool // the paths a change report includes
	eventsNext uint64                  // the store's next event number when the events were taken
}

// Done reports whether the last message was produced.
func (r *Report) Done() bool { return r.done }

// buffered is the number of bytes the report holds between messages.
func (r *Report) buffered() int {
	n := 0
	for _, b := range r.queue {
		n += len(b)
	}
	for _, b := range r.events {
		n += len(b)
	}
	return n + 12*len(r.cur)
}

// peek makes sure the queue holds the next attribute report, if there is one.
func (r *Report) peek() error {
	for len(r.queue) == 0 {
		switch {
		case len(r.cur) > 0:
			cp := r.cur[0]
			r.cur = r.cur[1:]
			b, err := r.s.readOne(r.ctx, cp, r.concrete, r.changes, r.req.DataVersionFilters)
			if err != nil {
				return err
			}
			r.queue = b
		case r.path < len(r.req.AttributeRequests):
			p := r.req.AttributeRequests[r.path]
			r.path++
			r.concrete = p.Endpoint.Present() && p.Cluster.Present() && p.Attribute.Present()
			r.cur = ExpandAttributePath(r.s.cfg.Model, p)
			if r.dirty != nil {
				r.cur = slices.DeleteFunc(r.cur, func(cp ConcretePath) bool { return !r.dirty(cp) })
			}
		default:
			return nil
		}
	}
	return nil
}

// Next returns the next ReportDataMessage, at most MaxPayload bytes (10.2.3):
// MoreChunked on all but the last, SuppressResponse on the last (8.4.3.3).
func (r *Report) Next() ([]byte, error) {
	if r.done {
		return nil, nil
	}
	var attrs, events [][]byte
	size := reportOverhead + 3 // +3: an EventReports array tag and end
	if r.subID.Present() {
		size += 6 // SubscriptionId
	}
	for {
		if err := r.peek(); err != nil {
			return nil, err
		}
		if len(r.queue) == 0 {
			break
		}
		if size+len(r.queue[0]) > MaxPayload && len(attrs) > 0 {
			break
		}
		attrs = append(attrs, r.queue[0])
		size += len(r.queue[0])
		r.queue = r.queue[1:]
	}
	if len(r.queue) == 0 {
		for len(r.events) > 0 && (size+len(r.events[0]) <= MaxPayload || len(attrs)+len(events) == 0) {
			events = append(events, r.events[0])
			size += len(r.events[0])
			r.events = r.events[1:]
		}
	}
	if err := r.peek(); err != nil {
		return nil, err
	}
	r.done = len(r.queue) == 0 && len(r.events) == 0
	return encodeReportData(r.subID, attrs, events, !r.done, r.done && !r.subscribe)
}

// readOne returns the AttributeReportIBs (anonymous-tag TLV) for one path: none,
// a status, a value, or a long list split into a replace and appends (10.6.4.3.1).
func (s *Server) readOne(ctx *Context, p ConcretePath, concrete, changes bool, filters []DataVersionFilter) ([][]byte, error) {
	cl, attr, st := s.attrStatus(ctx, p, concrete)
	if st != Success {
		if !concrete {
			return nil, nil
		}
		b, err := encodeReport(AttributeReport{Status: &AttributeStatus{Path: p.ib(), Status: StatusIB{Status: st}}})
		return [][]byte{b}, err
	}
	if changes && attr.ChangesOmitted {
		return nil, nil // 7.7.1: no delta changes in a subscription
	}
	info := cl.Info()
	version := cl.DataVersion()
	if filtered(filters, p, version) {
		return nil, nil
	}
	w := tlv.NewWriter()
	var err error
	if isGlobal(p.Attribute) {
		err = readGlobal(info, p.Attribute, w)
	} else {
		err = cl.Read(ctx, p.Attribute, w, tlv.Anonymous())
	}
	value, werr := w.Bytes()
	if err == nil && werr != nil {
		err = werr
	}
	if err != nil {
		st := StatusOf(err)
		if st.Status == Success {
			st.Status = Failure
		}
		b, err := encodeReport(AttributeReport{Status: &AttributeStatus{Path: p.ib(), Status: st}})
		return [][]byte{b}, err
	}
	data := AttributeData{DataVersion: some(version), Path: p.ib(), Data: value}
	b, err := encodeReport(AttributeReport{Data: &data})
	if err != nil || len(b) <= maxReportIB {
		return [][]byte{b}, err
	}
	if !attr.List && !isGlobal(p.Attribute) {
		b, err := encodeReport(AttributeReport{Status: &AttributeStatus{Path: p.ib(), Status: StatusIB{Status: ResourceExhausted}}})
		return [][]byte{b}, err // a value larger than any message
	}
	return splitList(data)
}

// attrStatus applies 8.4.3.2 step 1.b (concrete) or 1.c (expanded) to a path: Success
// with its cluster and attribute, or the status a concrete path gets.
func (s *Server) attrStatus(ctx *Context, p ConcretePath, concrete bool) (Cluster, AttributeInfo, Status) {
	if concrete && !s.allowed(ctx, p.Endpoint, p.Cluster, access.View) {
		return nil, AttributeInfo{}, UnsupportedAccess
	}
	cl, epOK := findCluster(s.cfg.Model, p.Endpoint, p.Cluster)
	switch {
	case !epOK:
		return nil, AttributeInfo{}, UnsupportedEndpoint
	case cl == nil:
		return nil, AttributeInfo{}, UnsupportedCluster
	}
	attr, ok := cl.Info().attribute(p.Attribute)
	switch {
	case !ok:
		return nil, AttributeInfo{}, UnsupportedAttribute
	case attr.Read == 0:
		return nil, AttributeInfo{}, UnsupportedRead
	case !s.allowed(ctx, p.Endpoint, p.Cluster, attr.Read):
		return nil, AttributeInfo{}, UnsupportedAccess
	}
	return cl, attr, Success
}

// filtered reports a path whose cluster matches DataVersionFilters, all with its current version (8.4.3.2 step 3.a).
func filtered(filters []DataVersionFilter, p ConcretePath, version uint32) bool {
	match := false
	for _, f := range filters {
		e, okE := f.Path.Endpoint.Get()
		c, okC := f.Path.Cluster.Get()
		if !okE || !okC || e != p.Endpoint || c != p.Cluster {
			continue
		}
		if f.DataVersion != version {
			return false
		}
		match = true
	}
	return match
}

// splitList encodes a list too long for one message as an empty list followed by
// one append per item (10.6.4.3.1, second pattern).
func splitList(d AttributeData) ([][]byte, error) {
	r := tlv.NewReader(d.Data)
	if err := r.Next(); err != nil || r.Kind() != tlv.KindArray {
		return nil, ErrMalformed
	}
	empty := []byte{0x16, 0x18} // anonymous empty array
	first := d
	first.Data = empty
	b, err := encodeReport(AttributeReport{Data: &first})
	if err != nil {
		return nil, err
	}
	out := [][]byte{b}
	if err := r.Enter(); err != nil {
		return nil, err
	}
	for {
		err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		item, err := element(r)
		if err != nil {
			return nil, err
		}
		add := d
		add.Path.ListIndex = some(dm.Null[uint16]())
		add.Data = item
		b, err := encodeReport(AttributeReport{Data: &add})
		if err != nil {
			return nil, err
		}
		if len(b) > maxReportIB {
			return nil, ResourceExhausted // one item larger than a message
		}
		out = append(out, b)
	}
	return out, nil
}

func encodeReport(a AttributeReport) ([]byte, error) {
	w := tlv.NewWriter()
	if err := a.Encode(w, tlv.Anonymous()); err != nil {
		return nil, err
	}
	return w.Bytes()
}

func readGlobal(info *ClusterInfo, id uint32, w *tlv.Writer) error {
	t := tlv.Anonymous()
	switch id {
	case AttrClusterRevision:
		w.Uint(t, uint64(info.Revision))
	case AttrFeatureMap:
		w.Uint(t, uint64(info.FeatureMap))
	case AttrAttributeList:
		w.StartArray(t)
		for _, a := range info.Attributes {
			w.Uint(tlv.Anonymous(), uint64(a.ID))
		}
		for _, g := range []uint32{AttrGeneratedCommandList, AttrAcceptedCommandList, AttrAttributeList, AttrFeatureMap, AttrClusterRevision} {
			w.Uint(tlv.Anonymous(), uint64(g))
		}
		w.End()
	case AttrAcceptedCommandList:
		w.StartArray(t)
		for _, c := range info.Accepted {
			w.Uint(tlv.Anonymous(), uint64(c.ID))
		}
		w.End()
	case AttrGeneratedCommandList:
		w.StartArray(t)
		for _, c := range info.Generated {
			w.Uint(tlv.Anonymous(), uint64(c))
		}
		w.End()
	}
	return w.Err()
}

// eventPaths applies 8.4.3.2 step 4 to event request paths: an EventStatusIB for each
// failing concrete path, and the paths that remain.
func (s *Server) eventPaths(ctx *Context, paths []EventPath) ([][]byte, []EventPath, error) {
	var out [][]byte
	var kept []EventPath
	for _, p := range paths {
		e, hasE := p.Endpoint.Get()
		c, hasC := p.Cluster.Get()
		id, hasID := p.Event.Get()
		if !hasE || !hasC || !hasID {
			kept = append(kept, p)
			continue
		}
		st := s.eventStatus(ctx, ConcreteEventPath{e, c, id})
		if st == Success {
			kept = append(kept, p)
			continue
		}
		w := tlv.NewWriter()
		ib := EventPath{Endpoint: p.Endpoint, Cluster: p.Cluster, Event: p.Event}
		if err := (EventReport{Status: &EventStatus{Path: ib, Status: StatusIB{Status: st}}}).Encode(w, tlv.Anonymous()); err != nil {
			return nil, nil, err
		}
		b, err := w.Bytes()
		if err != nil {
			return nil, nil, err
		}
		out = append(out, b)
	}
	return out, kept, nil
}

// eventStatus is the status of a concrete event path (8.4.3.2 step 4.a), Success if it passes.
func (s *Server) eventStatus(ctx *Context, p ConcreteEventPath) Status {
	if !s.allowed(ctx, p.Endpoint, p.Cluster, access.View) {
		return UnsupportedAccess
	}
	cl, ok := findCluster(s.cfg.Model, p.Endpoint, p.Cluster)
	switch {
	case !ok:
		return UnsupportedEndpoint
	case cl == nil:
		return UnsupportedCluster
	}
	ev, ok := cl.Info().event(p.Event)
	if !ok {
		return UnsupportedEvent
	}
	if !s.allowed(ctx, p.Endpoint, p.Cluster, ev.Read) {
		return UnsupportedAccess
	}
	return Success
}

// eventVisible applies 8.4.3.2 step 6.a to a record: covered by a path, existent, readable
// by the subject, and of the accessing fabric when fabric-sensitive (7.14.4), never when
// fabric-sensitive without a fabric.
func (s *Server) eventVisible(ctx *Context, paths []EventPath, r *EventRecord) bool {
	if !slices.ContainsFunc(paths, func(p EventPath) bool { return p.Covers(r.Path) }) {
		return false
	}
	cl, _ := findCluster(s.cfg.Model, r.Path.Endpoint, r.Path.Cluster)
	if cl == nil {
		return false
	}
	ev, ok := cl.Info().event(r.Path.Event)
	if !ok || !s.allowed(ctx, r.Path.Endpoint, r.Path.Cluster, ev.Read) {
		return false
	}
	return !ev.FabricSensitive || r.Fabric != 0 && r.Fabric == ctx.Fabric() // without a fabric: nobody
}

// eventMin is the smallest event number the filters ask for (8.4.3.2 step 6.a.i); a filter
// naming another node does not apply.
func eventMin(ctx *Context, filters []EventFilter) uint64 {
	var min uint64
	for _, f := range filters {
		if n, ok := f.Node.Get(); ok && (ctx.Session == nil || n != ctx.Session.LocalNode()) {
			continue
		}
		if f.EventMin > min {
			min = f.EventMin
		}
	}
	return min
}

// addEvents queues the event statuses and then the records numbered min or more that paths select.
func (r *Report) addEvents(statuses [][]byte, paths []EventPath, min uint64) error {
	r.events = append(r.events, statuses...)
	es := r.s.cfg.Events
	if es == nil || len(paths) == 0 {
		return nil
	}
	r.eventsNext = es.Next()
	for _, rec := range es.Since(min, func(rec *EventRecord) bool { return r.s.eventVisible(r.ctx, paths, rec) }) {
		b, err := rec.encode()
		if err != nil {
			return err
		}
		r.events = append(r.events, b)
	}
	return nil
}

// encodeReportData writes one ReportDataMessage around already encoded reports.
func encodeReportData(subID dm.Optional[uint32], attrs, events [][]byte, more, suppress bool) ([]byte, error) {
	return encodeMessage(func(w *tlv.Writer) error {
		putOptU32(w, 0, subID)
		if len(attrs) > 0 {
			w.StartArray(tlv.Context(1))
			for _, b := range attrs {
				if err := putElement(w, tlv.Anonymous(), b); err != nil {
					return err
				}
			}
			w.End()
		}
		if len(events) > 0 {
			w.StartArray(tlv.Context(2))
			for _, b := range events {
				if err := putElement(w, tlv.Anonymous(), b); err != nil {
					return err
				}
			}
			w.End()
		}
		if more {
			w.Bool(tlv.Context(3), true)
		}
		if suppress {
			w.Bool(tlv.Context(4), true)
		}
		return nil
	})
}
