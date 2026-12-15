package endpoint

import (
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	desc "github.com/Domktorymysli/vclu-loom/clusters/descriptor"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// manual collects work handed to Go so a test decides when and in which order it runs.
type manual struct{ fs []func() }

func (m *manual) Go(f func()) { m.fs = append(m.fs, f) }

// runLIFO runs the collected work newest first: separate workers would deliver out of order.
func (m *manual) runLIFO() {
	for len(m.fs) > 0 {
		f := m.fs[len(m.fs)-1]
		m.fs = m.fs[:len(m.fs)-1]
		f()
	}
}

func newEnv(ep uint16) *Env {
	return &Env{Endpoint: ep, Clock: clock.NewFake(time.Unix(0, 0)), Store: storage.NewMemory()}
}

// One driver per Env: outputs arrive in the order sent, whatever order workers run in.
func TestDriverOrder(t *testing.T) {
	m := &manual{}
	env := newEnv(1)
	env.Go = m.Go
	var got []string
	on := NewOutlet(env, "on", func(v bool) error { got = append(got, fmt.Sprint("on=", v)); return nil })
	level := NewOutlet(env, "level", func(v uint8) error { got = append(got, fmt.Sprint("level=", v)); return nil })
	level.Send(1)
	level.Send(200)
	on.Send(false)
	m.runLIFO()
	if want := []string{"level=200", "on=false"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// Coalescing keeps the latest value and moves it after outputs sent in between.
func TestDriverCoalesces(t *testing.T) {
	d := NewDriver(func(func()) {}) // nothing runs until drain
	var got []string
	for _, c := range []struct{ k, v string }{{"a", "1"}, {"b", "1"}, {"a", "2"}} {
		d.Send(c.k, func() { got = append(got, c.k+c.v) })
	}
	d.drain()
	if want := []string{"b1", "a2"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// A shared driver orders the outputs of several endpoints (one bus).
func TestSharedDriver(t *testing.T) {
	m := &manual{}
	d := NewDriver(m.Go)
	var got []string
	for _, ep := range []uint16{1, 2} {
		env := newEnv(ep)
		env.Driver = d
		o := NewOutlet(env, "on", func(v bool) error { got = append(got, fmt.Sprint(ep, v)); return nil })
		o.Send(true)
	}
	m.runLIFO()
	if want := []string{"1 true", "2 true"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// Run never calls Post on the caller's goroutine, keeps order, and refuses without a loop or after Close.
func TestRun(t *testing.T) {
	m := &manual{}
	env := newEnv(1)
	env.Go = m.Go
	var posted []func()
	env.Post = func(f func()) { posted = append(posted, f) }
	var got []int
	for i := range 3 {
		if err := env.Run(func() { got = append(got, i) }); err != nil {
			t.Fatal(err)
		}
	}
	if len(posted) != 0 || len(m.fs) != 1 {
		t.Fatalf("posted %d on the caller, %d hand-offs", len(posted), len(m.fs))
	}
	m.runLIFO()
	posted[0]()
	if !slices.Equal(got, []int{0, 1, 2}) {
		t.Errorf("%v", got)
	}
	env.Close()
	if err := env.Run(func() {}); !errors.Is(err, ErrClosed) {
		t.Errorf("after Close: %v", err)
	}
	if err := newEnv(1).Run(func() {}); !errors.Is(err, ErrNoLoop) {
		t.Errorf("no loop: %v", err)
	}
}

// After Close no timer fires and no output is sent.
func TestClose(t *testing.T) {
	env := newEnv(1)
	env.Go = func(f func()) { f() }
	fired, sent := false, false
	env.AfterFunc(time.Second, func() { fired = true })
	o := NewOutlet(env, "x", func(bool) error { sent = true; return nil })
	env.Close()
	env.Clock.(*clock.Fake).Advance(time.Minute)
	o.Send(true)
	if fired || sent {
		t.Errorf("fired %v sent %v", fired, sent)
	}
}

type counting struct {
	*storage.Memory
	sets int
}

func (c *counting) Set(k string, v []byte) error { c.sets++; return c.Memory.Set(k, v) }

// Save skips unchanged values; SaveLater writes once per SaveDelay, Flush at once.
func TestBasePersistence(t *testing.T) {
	store := &counting{Memory: storage.NewMemory()}
	env := newEnv(3)
	env.Store = store
	b := NewBase(env, 6)
	_ = b.Save(0, []byte{1})
	_ = b.Save(0, []byte{1})
	for i := range 50 {
		b.SaveLater(0, []byte{byte(i)})
	}
	if store.sets != 1 {
		t.Fatalf("%d writes before the delay", store.sets)
	}
	env.Clock.(*clock.Fake).Advance(SaveDelay)
	if v, _ := store.Get(b.Key(0)); store.sets != 2 || v[0] != 49 {
		t.Errorf("%d writes, value %v", store.sets, v)
	}
	b.SaveLater(0, []byte{7})
	b.Flush()
	if v, _ := store.Get(b.Key(0)); store.sets != 3 || v[0] != 7 || b.Key(0) != "attr.3.00000006.00000000" {
		t.Errorf("flush: %d writes, %v, key %s", store.sets, v, b.Key(0))
	}
}

type fakeCluster struct{ id uint32 }

func (c fakeCluster) Info() *im.ClusterInfo                                 { return &im.ClusterInfo{ID: c.id} }
func (fakeCluster) DataVersion() uint32                                     { return 0 }
func (fakeCluster) Read(*im.Context, uint32, *tlv.Writer, tlv.Tag) error    { return nil }
func (fakeCluster) Write(*im.Context, uint32, im.ListOp, *tlv.Reader) error { return nil }
func (fakeCluster) Invoke(*im.Context, uint32, *tlv.Reader) (im.Response, error) {
	return im.Response{}, nil
}

// The Descriptor lists the device types and the servers in cluster ID order.
func TestDescriptor(t *testing.T) {
	e := New(newEnv(1), []DeviceType{DimmableLight}, fakeCluster{8}, fakeCluster{6})
	w := tlv.NewWriter()
	if err := e.desc.Read(&im.Context{}, uint32(desc.AttributeServerList), w, tlv.Anonymous()); err != nil {
		t.Fatal(err)
	}
	b, _ := w.Bytes()
	v, _ := tlv.Decode(b)
	var ids []uint64
	for _, c := range v[0].Children {
		ids = append(ids, c.Uint)
	}
	if !slices.Equal(ids, []uint64{6, 8, uint64(desc.ID)}) || !e.HasDeviceType(0x0101) || e.HasDeviceType(0x0100) {
		t.Errorf("ServerList %v", ids)
	}
}

// A failed value reverts to the last confirmed one only when no newer value was sent
// since: a stale failure must not clobber a newer command's value.
func TestOutletRevertOrdering(t *testing.T) {
	m := &manual{}
	env := newEnv(1)
	env.Go = m.Go
	var o *Outlet[uint8]
	var calls, reverts []uint8
	fail := map[uint8]bool{100: true}
	o = NewOutlet(env, "level", func(v uint8) error {
		calls = append(calls, v)
		if v == 100 {
			o.Send(200) // a newer command arrives while 100 is on the bus
		}
		if fail[v] {
			return errors.New("bus error")
		}
		return nil
	})
	o.OnRevert(func(v uint8) { reverts = append(reverts, v) })
	o.Confirm(50)
	o.Send(100)
	m.runLIFO()
	if !slices.Equal(calls, []uint8{100, 200}) || len(reverts) != 0 || o.confirmed != 200 {
		t.Fatalf("calls %v, reverts %v, confirmed %d", calls, reverts, o.confirmed)
	}
	// The latest value fails: back to the confirmed one.
	fail[201] = true
	o.Send(201)
	m.runLIFO()
	if !slices.Equal(reverts, []uint8{200}) {
		t.Fatalf("reverts %v", reverts)
	}
	// Nothing confirmed yet: nothing to revert to.
	o2 := NewOutlet(env, "other", func(bool) error { return errors.New("x") })
	o2.OnRevert(func(bool) { t.Error("reverted without a confirmed value") })
	o2.Send(true)
	m.runLIFO()
}

// Env.Command without a deferrable request answers at once; outlet calls still run.
func TestCommandWithoutDefer(t *testing.T) {
	m := &manual{}
	env := newEnv(1)
	env.Go = m.Go
	n := 0
	o := NewOutlet(env, "on", func(bool) error { n++; return nil })
	_, err := env.Command(&im.Context{}, func() (im.Response, error) { o.Send(true); return im.Response{}, nil })
	if err != nil || env.op != nil {
		t.Fatal(err, env.op)
	}
	m.runLIFO()
	if n != 1 {
		t.Fatal(n)
	}
}

// Callbacks on real goroutines end: none is left once the values are delivered.
func TestOutletNoGoroutineLeak(t *testing.T) {
	base := runtime.NumGoroutine()
	results := make(chan func(), 64)
	env := newEnv(1)
	env.Post = func(f func()) { results <- f }
	o := NewOutlet(env, "level", func(uint8) error { return nil })
	for i := range 50 {
		o.Send(uint8(i))
	}
	for o.confirmed != 49 {
		(<-results)()
	}
	for i := 0; runtime.NumGoroutine() > base; i++ {
		if i > 1e6 {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), base)
		}
		runtime.Gosched()
	}
}

// Callbacks that end before the command returns (run inline) answer it directly.
func TestCommandInlineFailure(t *testing.T) {
	env := newEnv(1)
	env.Go = func(f func()) { f() }
	o := NewOutlet(env, "on", func(bool) error { return errors.New("bus error") })
	if _, err := env.Command(&im.Context{}, func() (im.Response, error) { o.Send(true); return im.Response{}, nil }); err == nil {
		t.Fatal("inline failure answered SUCCESS")
	}
}

// goid is the current goroutine's number, from its stack header.
func goid() string {
	b := make([]byte, 64)
	b = b[:runtime.Stack(b, false)]
	return strings.Fields(string(b))[1]
}

// Without a loop (Post nil) callbacks and their results run on the caller's goroutine
// and a command is answered at once: nothing completes a deferred response off the loop.
func TestNoLoopStaysOnCaller(t *testing.T) {
	env := &Env{Endpoint: 1, Clock: clock.NewFake(time.Unix(0, 0))}
	me := goid()
	var ran, reverted string
	o := NewOutlet(env, "out", func(bool) error { ran = goid(); return errors.New("no answer") })
	o.OnRevert(func(bool) { reverted = goid() })
	o.Confirm(false)
	resp, err := env.Command(&im.Context{}, func() (im.Response, error) { o.Send(true); return im.Response{}, nil })
	if ran != me || reverted != me {
		t.Fatalf("callback on goroutine %q, revert on %q, caller %s", ran, reverted, me)
	}
	if err == nil || resp.Fields != nil {
		t.Errorf("the inline failure is the answer: %v", err)
	}
}
