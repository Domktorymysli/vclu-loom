package im

import (
	"slices"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/exchange"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Global attributes (7.13, Table 93) the server answers for every cluster.
const (
	AttrGeneratedCommandList uint32 = 0xFFF8
	AttrAcceptedCommandList  uint32 = 0xFFF9
	AttrAttributeList        uint32 = 0xFFFB
	AttrFeatureMap           uint32 = 0xFFFC
	AttrClusterRevision      uint32 = 0xFFFD
)

func isGlobal(id uint32) bool {
	switch id {
	case AttrGeneratedCommandList, AttrAcceptedCommandList, AttrAttributeList, AttrFeatureMap, AttrClusterRevision:
		return true
	}
	return false
}

// AttributeInfo describes a cluster attribute: its access and qualities (7.6).
type AttributeInfo struct {
	ID    uint32
	Read  access.Privilege // 0: not readable
	Write access.Privilege // 0: not writable
	Timed bool             // T: writes need a Timed Write
	List  bool             // the value is a list
	// FabricScoped marks a fabric-scoped list (7.13): writes need an accessing fabric.
	FabricScoped bool
	Fixed        bool // F
	// ChangesOmitted (C, 7.7.1): never in a subscription's change reports, only when primed.
	ChangesOmitted bool
}

// CommandInfo describes an accepted command (7.15).
type CommandInfo struct {
	ID           uint32
	Privilege    access.Privilege
	Timed        bool // T: needs a Timed Invoke
	FabricScoped bool // F: needs an accessing fabric
}

// ClusterInfo is what the server needs to know about a cluster instance.
type ClusterInfo struct {
	ID         uint32
	Revision   uint16
	FeatureMap uint32
	Attributes []AttributeInfo // cluster attributes; the global ones are added by the server
	Accepted   []CommandInfo
	Generated  []uint32
	Events     []EventInfo // events the cluster instance supports (7.14)
}

func (c *ClusterInfo) attribute(id uint32) (AttributeInfo, bool) {
	if isGlobal(id) {
		return AttributeInfo{ID: id, Read: access.View, List: id < AttrFeatureMap}, true
	}
	i := slices.IndexFunc(c.Attributes, func(a AttributeInfo) bool { return a.ID == id })
	if i < 0 {
		return AttributeInfo{}, false
	}
	return c.Attributes[i], true
}

// attributeIDs is the expansion order of a wildcard attribute: ClusterRevision,
// FeatureMap, the cluster's attributes, then GeneratedCommandList,
// AcceptedCommandList and AttributeList (as CHIP's TestAttributePathExpandIterator).
func (c *ClusterInfo) attributeIDs() []uint32 {
	ids := []uint32{AttrClusterRevision, AttrFeatureMap}
	for _, a := range c.Attributes {
		ids = append(ids, a.ID)
	}
	return append(ids, AttrGeneratedCommandList, AttrAcceptedCommandList, AttrAttributeList)
}

func (c *ClusterInfo) command(id uint32) (CommandInfo, bool) {
	i := slices.IndexFunc(c.Accepted, func(a CommandInfo) bool { return a.ID == id })
	if i < 0 {
		return CommandInfo{}, false
	}
	return c.Accepted[i], true
}

// ListOp is how a write changes a list attribute (10.6.4.3.1).
type ListOp uint8

const (
	Replace ListOp = iota // ListIndex omitted: the data replaces the value
	Append                // ListIndex null: the data is one item to add
)

// Encoder is a value with a TLV form, as the generated cluster types.
type Encoder interface {
	EncodeTLV(w *tlv.Writer, t tlv.Tag) error
}

// Response is what a command handler answers: a response command with its
// fields, or nothing (Command 0 and Fields nil) for a SUCCESS status.
type Response struct {
	Command uint32
	Fields  Encoder
}

// Cluster is a cluster server instance on an endpoint.
type Cluster interface {
	Info() *ClusterInfo
	// DataVersion is the cluster instance's data version (7.10.3).
	DataVersion() uint32
	// Read writes the value of a cluster attribute with tag t; global attributes never reach it.
	Read(ctx *Context, attr uint32, w *tlv.Writer, t tlv.Tag) error
	// Write changes an attribute from the element r is positioned on; op tells list writes apart.
	Write(ctx *Context, attr uint32, op ListOp, r *tlv.Reader) error
	// Invoke runs a command with its fields (r is positioned on the structure).
	Invoke(ctx *Context, cmd uint32, r *tlv.Reader) (Response, error)
}

// DataModel is the node's endpoints and their clusters, in ascending order.
type DataModel interface {
	Endpoints() []uint16
	Clusters(endpoint uint16) []Cluster
}

func findCluster(m DataModel, endpoint uint16, id uint32) (Cluster, bool) {
	cs := m.Clusters(endpoint)
	if cs == nil && !slices.Contains(m.Endpoints(), endpoint) {
		return nil, false
	}
	for _, c := range cs {
		if c.Info().ID == id {
			return c, true
		}
	}
	return nil, true
}

// Context is the request a handler serves: who asks (6.6.6.3) and how.
type Context struct {
	Subject        access.SubjectDescriptor
	Session        *session.Secure    // nil in tests without a session
	Exchange       *exchange.Exchange // nil in tests without an exchange
	FabricFiltered bool               // a Read with FabricFiltered (8.4.2.1)
	Timed          bool               // part of a Timed Write or Invoke
	after          []func()
	inv            *invocation // set while a command of a deferrable Invoke runs
	cur, deferred  *Deferred
	// writeACL caches access decisions for the whole Write transaction, all chunks
	// (CHIP WriteHandler mACLCheckCache): a write to the ACL cannot revoke its own later chunks.
	writeACL map[aclKey]bool
}

// After runs f once the response to this request has been handed to the exchange,
// e.g. to close the session the request came on. It runs also when the response
// cannot be sent: none of the root clusters' after-actions depend on delivery.
func (c *Context) After(f func()) { c.after = append(c.after, f) }

// Defer, called by a cluster's Invoke, makes the command's response wait: the
// exchange stays open (its request acknowledged at once) until Complete or the
// server's InvokeTimeout. Invoke then returns (Response{}, nil); an error return
// still answers at once. nil when the request cannot wait (no exchange, e.g. tests).
func (c *Context) Defer() *Deferred {
	if c.cur == nil {
		return nil
	}
	c.deferred = c.cur
	return c.deferred
}

// Fabric returns the accessing fabric index, 0 for none (7.5.2).
func (c *Context) Fabric() uint8 { return c.Subject.FabricIndex }

func (c *Context) runAfter() {
	fs := c.after
	c.after = nil
	for _, f := range fs {
		f()
	}
}

type aclKey struct {
	path ConcretePath
	priv access.Privilege
}
