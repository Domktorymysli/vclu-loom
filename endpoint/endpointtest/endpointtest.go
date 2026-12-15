// Package endpointtest drives a cluster server without the Interaction Model, as
// CHIP's ClusterTester (src/app/server-cluster/testing/ClusterTester.h): invoke a
// command, read and write an attribute, and record attribute changes.
package endpointtest

import (
	"slices"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// Recorder keeps the attribute changes of an Env (CHIP's dirty list).
type Recorder struct{ Changes []endpoint.Change }

// Dirty reports whether attr of cluster was changed and reportable since the last Clear.
func (r *Recorder) Dirty(cluster, attr uint32) bool {
	return slices.ContainsFunc(r.Changes, func(c endpoint.Change) bool {
		return c.Cluster == cluster && c.Attribute == attr && !c.Quiet
	})
}

// Clear forgets the recorded changes.
func (r *Recorder) Clear() { r.Changes = nil }

// Env returns an environment on endpoint 1 with a fake clock, a memory store, the
// loop and application callbacks run inline, and the recorder of its changes.
func Env(store storage.Store) (*endpoint.Env, *clock.Fake, *Recorder) {
	clk := clock.NewFake(time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC))
	if store == nil {
		store = storage.NewMemory()
	}
	rec := &Recorder{}
	env := &endpoint.Env{Endpoint: 1, Clock: clk, Store: store, Go: func(f func()) { f() }, Post: func(f func()) { f() },
		Changed: func(c endpoint.Change) { rec.Changes = append(rec.Changes, c) }}
	return env, clk, rec
}

// Ctx is a request context of an Operate-or-higher CASE subject on fabric 1.
func Ctx() *im.Context {
	return &im.Context{Subject: access.SubjectDescriptor{FabricIndex: 1, AuthMode: access.CASE, Subject: 0x1122}}
}

// Invoke runs a command with the given fields (nil: an empty structure).
func Invoke(c im.Cluster, cmd uint32, fields im.Encoder) (im.Response, error) {
	return InvokeAs(c, 1, cmd, fields)
}

// InvokeAs runs a command for a subject of the given fabric.
func InvokeAs(c im.Cluster, fabric uint8, cmd uint32, fields im.Encoder) (im.Response, error) {
	w := tlv.NewWriter()
	if fields == nil {
		w.StartStruct(tlv.Anonymous())
		w.End()
	} else if err := fields.EncodeTLV(w, tlv.Anonymous()); err != nil {
		return im.Response{}, err
	}
	b, err := w.Bytes()
	if err != nil {
		return im.Response{}, err
	}
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return im.Response{}, err
	}
	ctx := Ctx()
	ctx.Subject.FabricIndex = fabric
	return c.Invoke(ctx, cmd, r)
}

// Read returns a reader positioned on the attribute's value.
func Read(c im.Cluster, attr uint32) (*tlv.Reader, error) {
	w := tlv.NewWriter()
	if err := c.Read(Ctx(), attr, w, tlv.Anonymous()); err != nil {
		return nil, err
	}
	b, err := w.Bytes()
	if err != nil {
		return nil, err
	}
	r := tlv.NewReader(b)
	return r, r.Next()
}

// ReadUint reads an unsigned attribute; null is (0, false).
func ReadUint(c im.Cluster, attr uint32) (uint64, bool, error) {
	r, err := Read(c, attr)
	if err != nil {
		return 0, false, err
	}
	if r.Kind() == tlv.KindNull {
		return 0, false, nil
	}
	v, err := r.Uint()
	return v, true, err
}

// ReadBool reads a bool attribute.
func ReadBool(c im.Cluster, attr uint32) (bool, error) {
	r, err := Read(c, attr)
	if err != nil {
		return false, err
	}
	return r.Bool()
}

// Write writes the value put by enc (with an anonymous tag).
func Write(c im.Cluster, attr uint32, enc func(w *tlv.Writer, t tlv.Tag)) error {
	w := tlv.NewWriter()
	enc(w, tlv.Anonymous())
	b, err := w.Bytes()
	if err != nil {
		return err
	}
	r := tlv.NewReader(b)
	if err := r.Next(); err != nil {
		return err
	}
	return c.Write(Ctx(), attr, im.Replace, r)
}

// WriteUint writes an unsigned value.
func WriteUint(c im.Cluster, attr uint32, v uint64) error {
	return Write(c, attr, func(w *tlv.Writer, t tlv.Tag) { w.Uint(t, v) })
}

// WriteNull writes null.
func WriteNull(c im.Cluster, attr uint32) error {
	return Write(c, attr, func(w *tlv.Writer, t tlv.Tag) { w.Null(t) })
}

// AttributeIDs lists the cluster's own attributes (no globals).
func AttributeIDs(c im.Cluster) []uint32 {
	var out []uint32
	for _, a := range c.Info().Attributes {
		out = append(out, a.ID)
	}
	return out
}

// CommandIDs lists the accepted commands.
func CommandIDs(c im.Cluster) []uint32 {
	var out []uint32
	for _, a := range c.Info().Accepted {
		out = append(out, a.ID)
	}
	return out
}

// SameSet reports whether a and b hold the same IDs in any order.
func SameSet(a, b []uint32) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
