package endpoint

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// SaveDelay bounds how often a value changing many times (a fade) is written.
const SaveDelay = 2 * time.Second

// Base is embedded by cluster servers: data version (7.10.3), change
// notification and persistence of non-volatile attributes. Writes of an unchanged
// value are skipped; SaveLater coalesces writes until SaveDelay passes.
type Base struct {
	Env     *Env
	cluster uint32
	version uint32
	saved   map[uint32]string
	pending map[uint32][]byte
	flush   *Timer
}

// NewBase starts the data version at a random value (7.10.3).
func NewBase(env *Env, cluster uint32) Base {
	return Base{Env: env, cluster: cluster, version: env.seed(), saved: map[uint32]string{}, pending: map[uint32][]byte{}}
}

// DataVersion is im.Cluster.
func (b *Base) DataVersion() uint32 { return b.version }

// MarksDirty is im.DirtyReporter: servers report their own changes through
// Env.Changed (Quiet ones are not reported, 7.7.8), so the IM does not watch the data version.
func (b *Base) MarksDirty() bool { return true }

// Notify bumps the data version and tells the report engine.
func (b *Base) Notify(attr uint32, quiet bool) {
	b.version++
	if b.Env.Changed != nil && !b.Env.Closed() { // removed meanwhile (Remove from the change hook)
		b.Env.Changed(Change{Endpoint: b.Env.Endpoint, Cluster: b.cluster, Attribute: attr, Quiet: quiet})
	}
}

// LogEvent records event of this cluster instance in Env.Events (INFO, no fabric);
// false when there is no log or recording failed (logged).
func (b *Base) LogEvent(event uint32, data im.Encoder) (uint64, bool) {
	if b.Env.Events == nil {
		return 0, false
	}
	n, err := b.Env.Events.Log(im.ConcreteEventPath{Endpoint: b.Env.Endpoint, Cluster: b.cluster, Event: event}, im.PriorityInfo, 0, data)
	if err != nil {
		b.Env.logf("endpoint %d: event 0x%04X/%d: %v", b.Env.Endpoint, b.cluster, event, err)
		return 0, false
	}
	return n, true
}

// Key is the storage key of an attribute of this cluster instance.
func (b *Base) Key(attr uint32) string {
	return fmt.Sprintf("%s%08x.%08x", AttrPrefix(b.Env.Endpoint), b.cluster, attr)
}

// ScenePrefix is the prefix of the scene table keys of an endpoint (behaviors/scenes).
func ScenePrefix(endpoint uint16) string { return fmt.Sprintf("scenes.%d.", endpoint) }

// AttrPrefix is the prefix of the attribute keys of an endpoint.
func AttrPrefix(endpoint uint16) string { return fmt.Sprintf("attr.%d.", endpoint) }

// Load returns a persisted attribute value; missing is (nil, false).
func (b *Base) Load(attr uint32) ([]byte, bool) {
	v, err := b.Env.store().Get(b.Key(attr))
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			b.Env.logf("endpoint %d: load %s: %v", b.Env.Endpoint, b.Key(attr), err)
		}
		return nil, false
	}
	b.saved[attr] = string(v)
	return v, true
}

// Save persists an attribute value now, unless it is what is stored already.
func (b *Base) Save(attr uint32, v []byte) error {
	delete(b.pending, attr)
	if b.Env.Closed() { // the endpoint was removed (its state deleted) while this ran
		return nil
	}
	if s, ok := b.saved[attr]; ok && s == string(v) {
		return nil
	}
	if err := b.Env.store().Set(b.Key(attr), v); err != nil {
		return err
	}
	b.saved[attr] = string(v)
	return nil
}

// SaveLogged persists and logs a failure; the value in memory stays.
func (b *Base) SaveLogged(attr uint32, v []byte) {
	if err := b.Save(attr, v); err != nil {
		b.Env.logf("endpoint %d: save %s: %v", b.Env.Endpoint, b.Key(attr), err)
	}
}

// SaveLater persists v within SaveDelay; later values replace it meanwhile.
func (b *Base) SaveLater(attr uint32, v []byte) {
	b.pending[attr] = v
	if !b.flush.Active() {
		b.flush = b.Env.AfterFunc(SaveDelay, b.Flush)
	}
}

// Flush writes the values SaveLater holds.
func (b *Base) Flush() {
	b.flush.Stop()
	for attr, v := range b.pending {
		b.SaveLogged(attr, v)
	}
}

// Null8 is the stored form of a null uint8 or enum8 (all ones, as CHIP's NumericAttributeTraits).
const Null8 = 0xFF

// privilege maps a data model XML privilege name.
func privilege(s string) access.Privilege {
	switch s {
	case "view":
		return access.View
	case "proxyView":
		return access.ProxyView
	case "operate":
		return access.Operate
	case "manage":
		return access.Manage
	case "admin":
		return access.Administer
	}
	return 0
}

func attrs(s string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Fields(s) {
		k, v, _ := strings.Cut(kv, "=")
		out[k] = v
	}
	return out
}

// AttributeInfo reads an attribute's access and qualities from the generated metadata.
func AttributeInfo(id uint32, typ, accessAttrs, quality string) im.AttributeInfo {
	a := attrs(accessAttrs)
	info := im.AttributeInfo{ID: id, List: strings.HasPrefix(typ, "list"), FabricScoped: a["fabricScoped"] == "true",
		Timed: a["timed"] == "true", Fixed: strings.Contains(quality, "persistence=fixed")}
	if a["read"] == "true" {
		info.Read = access.View
		if p := privilege(a["readPrivilege"]); p != 0 {
			info.Read = p
		}
	}
	if a["write"] == "true" {
		info.Write = access.Operate
		if p := privilege(a["writePrivilege"]); p != 0 {
			info.Write = p
		}
	}
	return info
}

// CommandInfo reads a command's access from the generated metadata.
func CommandInfo(id uint32, accessAttrs string) im.CommandInfo {
	a := attrs(accessAttrs)
	info := im.CommandInfo{ID: id, Privilege: access.Operate, Timed: a["timed"] == "true", FabricScoped: a["fabricScoped"] == "true"}
	if p := privilege(a["invokePrivilege"]); p != 0 {
		info.Privilege = p
	}
	return info
}

// Driver runs application callbacks outside the loop, one at a time, in the order
// they were sent. A callback sent again under the same key before it ran replaces
// the waiting one and moves to the end: the application sees the latest value of
// each output, in the order of the last changes.
type Driver struct {
	goFn    func(func())
	mu      sync.Mutex
	pending []call
	busy    bool
}

type call struct {
	key string
	run func()
}

// NewDriver returns a driver starting its work with goFn (nil: a goroutine).
func NewDriver(goFn func(func())) *Driver { return &Driver{goFn: goFn} }

// Send queues run under key; safe from any goroutine.
func (d *Driver) Send(key string, run func()) {
	d.mu.Lock()
	for i, c := range d.pending {
		if c.key == key {
			d.pending = append(d.pending[:i], d.pending[i+1:]...)
			break
		}
	}
	d.pending = append(d.pending, call{key, run})
	if d.busy {
		d.mu.Unlock()
		return
	}
	d.busy = true
	d.mu.Unlock()
	if d.goFn != nil {
		d.goFn(d.drain)
	} else {
		go d.drain()
	}
}

func (d *Driver) drain() {
	for {
		d.mu.Lock()
		if len(d.pending) == 0 {
			d.busy = false
			d.mu.Unlock()
			return
		}
		c := d.pending[0]
		d.pending = d.pending[1:]
		d.mu.Unlock()
		c.run()
	}
}

// Outlet hands the values of one output (a lamp's on/off, its level) to an
// application function through the Env's Driver. A value sent while a command runs
// (Env.Command) holds the command's response until the function returns. A failed
// value is reverted to the last confirmed one (OnRevert), unless a newer value was
// sent since; a value replaced while waiting in the Driver is answered with the
// outcome of the value that replaced it.
type Outlet[T any] struct {
	env     *Env
	d       *Driver
	key     string
	fn      func(T) error
	revert  func(T)
	confirm func(T)
	// loop only
	seq       uint64
	doneSeq   uint64 // seq of the last value whose function returned
	confirmed T
	known     bool

	mu     sync.Mutex
	queued *outCall[T] // waiting in the Driver, not started
}

type outCall[T any] struct {
	v       T
	seq     uint64
	waiters []*command
}

// NewOutlet returns an outlet for fn; a nil fn drops every value.
func NewOutlet[T any](env *Env, name string, fn func(T) error) *Outlet[T] {
	return &Outlet[T]{env: env, d: env.driver(), key: fmt.Sprintf("%d/%s", env.Endpoint, name), fn: fn}
}

// OnRevert sets what puts the attribute back to the last confirmed value after the
// function failed; it runs on the loop. nil: failures are only logged.
func (o *Outlet[T]) OnRevert(f func(T)) { o.revert = f }

// OnConfirm sets what runs on the loop when the function accepted a value (the device took it).
func (o *Outlet[T]) OnConfirm(f func(T)) { o.confirm = f }

// Confirm records v as the value at the device (the start value, a Report); on the loop.
func (o *Outlet[T]) Confirm(v T) {
	if o != nil {
		o.confirmed, o.known = v, true
	}
}

// Pending reports a value sent whose function has not returned yet; on the loop.
func (o *Outlet[T]) Pending() bool { return o != nil && o.doneSeq < o.seq }

// Send queues v; on the loop. Nothing is sent after Close.
func (o *Outlet[T]) Send(v T) {
	if o == nil || o.fn == nil || o.env.Closed() {
		return
	}
	o.seq++
	cmd := o.env.op
	o.mu.Lock()
	c := o.queued
	if c == nil {
		c = &outCall[T]{}
		o.queued = c
	}
	c.v, c.seq = v, o.seq
	if cmd != nil {
		c.waiters = append(c.waiters, cmd)
		cmd.wait++
	}
	o.mu.Unlock()
	o.d.Send(o.key, func() { o.run(c) })
}

// run calls the function outside the loop and hands the result back to it.
func (o *Outlet[T]) run(c *outCall[T]) {
	o.mu.Lock()
	if o.queued != c {
		o.mu.Unlock()
		return // taken by an earlier run of the same call
	}
	o.queued = nil
	v, seq, waiters := c.v, c.seq, c.waiters
	o.mu.Unlock()
	err := ErrClosed // the endpoint went away while the value waited: the command fails
	if !o.env.Closed() {
		err = o.fn(v)
	}
	o.env.toLoop(func() { o.done(v, seq, waiters, err) })
}

func (o *Outlet[T]) done(v T, seq uint64, waiters []*command, err error) {
	o.doneSeq = max(o.doneSeq, seq)
	if !o.env.Closed() {
		if err == nil {
			o.Confirm(v)
			if o.confirm != nil {
				o.confirm(v)
			}
		} else {
			o.env.logf("endpoint %d: %s(%v): %v", o.env.Endpoint, o.key, v, err)
			if seq == o.seq && o.known && o.revert != nil {
				o.revert(o.confirmed)
			}
		}
	}
	for _, w := range waiters {
		w.finish(err)
	}
}

// command collects the outlet calls of one command and answers it when they end.
type command struct {
	wait int
	err  error
	resp im.Response
	d    *im.Deferred
}

func (c *command) finish(err error) {
	if err != nil && c.err == nil {
		c.err = err
	}
	if c.wait--; c.wait == 0 && c.d != nil {
		if c.err != nil {
			c.d.Complete(im.Response{}, c.err)
		} else {
			c.d.Complete(c.resp, nil)
		}
	}
}

// Command runs a command handler (on the loop). When it handed values to outlets,
// the response waits for them (im.Context.Defer): SUCCESS when every function returned
// nil, else the first error's status (FAILURE for a plain error). Values handed over
// later (transition steps, timers) are not waited for. Without a deferrable request
// (ctx nil, tests) the response is immediate.
func (e *Env) Command(ctx *im.Context, f func() (im.Response, error)) (im.Response, error) {
	c := &command{}
	prev := e.op
	e.op = c
	resp, err := f()
	e.op = prev
	switch {
	case err != nil:
		return resp, err
	case c.wait == 0 && c.err != nil:
		return im.Response{}, c.err // the callbacks already ended (they ran inline)
	case c.wait == 0 || ctx == nil || e.Post == nil: // no loop: no deferred completion off it
		return resp, nil
	}
	c.resp = resp
	c.d = ctx.Defer()
	return resp, nil
}
