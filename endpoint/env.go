// Package endpoint is what application cluster servers (behaviors/*) share: the
// environment a server runs in (loop, clock, storage, change hook), a base with the
// data version and attribute persistence, the ordered hand-off of state to the
// application outside the loop, and endpoints with their Descriptor cluster (spec 9.5).
// matter.js counterpart: node/src/endpoint and node/src/behavior (Behavior, state).
//
// The API is provisional (architecture, open decision 6; docs/notes/app-api.md).
// Everything runs on the node loop unless a method says otherwise.
package endpoint

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/storage"
)

var (
	// ErrNoLoop is returned by Run when the Env has no Post: the node runs on the
	// caller's goroutine and cannot take calls from others.
	ErrNoLoop = errors.New("endpoint: no node loop (Config.Post is nil)")
	// ErrClosed is returned by Run after Close.
	ErrClosed = errors.New("endpoint: closed")
)

// Change is an attribute change for the report engine (8.5, 7.7).
// Quiet marks a change that need not be reported on its own (a countdown, a transition step).
type Change struct {
	Endpoint  uint16
	Cluster   uint32
	Attribute uint32
	Quiet     bool
}

// Env is the environment of the cluster servers of one endpoint; the node fills it.
type Env struct {
	Endpoint uint16
	Clock    clock.Clock
	// Post runs f on the node loop. nil: there is no loop, everything runs on the caller's
	// goroutine: timers where they fire (clock.Fake in tests), application callbacks inline
	// when Go is nil, commands answered at once (no deferred response), and Run refuses
	// calls (ErrNoLoop). A Go or Driver given then must not run callbacks concurrently.
	Post func(f func())
	// Store keeps non-volatile attributes; nil keeps them in memory.
	Store storage.Store
	// Changed is told about every attribute change (the report engine); nil ignores them.
	Changed func(Change)
	// Go runs application callbacks and loop hand-offs outside the loop; nil starts a goroutine.
	Go func(f func())
	// Driver orders the application callbacks; nil: one per Env (per device). Share one
	// across endpoints for a shared bus. Set it before creating the servers.
	Driver *Driver
	// Bridged marks a bridged device (9.12): its own state stands, so creating the servers
	// neither drives outputs nor applies StartUp* attributes; the application reports the state.
	Bridged bool
	Rand    io.Reader // data version seeds; nil is crypto/rand
	Logf    func(format string, args ...any)
	// Events is the node's event log (7.14) for the servers' events; nil drops them.
	Events *im.EventStore

	op *command // the command running on the loop (Command)

	mu        sync.Mutex
	closed    bool
	queue     []func()
	scheduled bool
}

// post runs f on the loop for the stack itself (timers, output errors); dropped after Close.
func (e *Env) post(f func()) {
	if e.Closed() {
		return
	}
	if e.Post == nil {
		f()
		return
	}
	e.Post(func() {
		if !e.Closed() {
			f()
		}
	})
}

// toLoop runs f on the loop, also after Close (results of outputs).
func (e *Env) toLoop(f func()) {
	if e.Post == nil {
		f()
		return
	}
	e.Post(f)
}

// Run queues f for the loop; safe from any goroutine, including the loop itself:
// the hand-off to Post happens on another goroutine, so the caller never blocks.
// Calls run in order.
func (e *Env) Run(f func()) error {
	if e.Post == nil {
		return ErrNoLoop
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ErrClosed
	}
	e.queue = append(e.queue, f)
	schedule := !e.scheduled
	e.scheduled = true
	e.mu.Unlock()
	if schedule {
		e.goFn(func() { e.Post(e.drain) })
	}
	return nil
}

func (e *Env) drain() {
	e.mu.Lock()
	q, closed := e.queue, e.closed
	e.queue, e.scheduled = nil, false
	e.mu.Unlock()
	if closed {
		return
	}
	for _, f := range q {
		f()
	}
}

// Close stops Run, timers and outputs of this Env; safe from any goroutine.
func (e *Env) Close() {
	e.mu.Lock()
	e.closed = true
	e.queue = nil
	e.mu.Unlock()
}

// Closed reports whether Close was called.
func (e *Env) Closed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

func (e *Env) goFn(f func()) {
	if e.Go != nil {
		e.Go(f)
	} else {
		go f()
	}
}

func (e *Env) driver() *Driver {
	if e.Driver == nil {
		g := e.Go
		if g == nil && e.Post == nil { // no loop to hand results back to: stay on this goroutine
			g = func(f func()) { f() }
		}
		e.Driver = NewDriver(g)
	}
	return e.Driver
}

func (e *Env) store() storage.Store {
	if e.Store == nil {
		e.Store = storage.NewMemory()
	}
	return e.Store
}

// Storage returns the store, a memory one when Store is nil.
func (e *Env) Storage() storage.Store { return e.store() }

func (e *Env) logf(format string, args ...any) {
	if e.Logf != nil {
		e.Logf(format, args...)
	}
}

// Log writes a line through Logf, if set.
func (e *Env) Log(format string, args ...any) { e.logf(format, args...) }

func (e *Env) seed() uint32 {
	r := e.Rand
	if r == nil {
		r = rand.Reader
	}
	var b [4]byte
	_, _ = io.ReadFull(r, b[:])
	return binary.LittleEndian.Uint32(b[:])
}

// Timer is a pending callback on the loop; Stop after it fired is harmless.
type Timer struct {
	t    clock.Timer
	live bool
}

// AfterFunc runs f on the loop after d; nothing runs after Close.
func (e *Env) AfterFunc(d time.Duration, f func()) *Timer {
	tm := &Timer{live: true}
	tm.t = e.Clock.AfterFunc(d, func() {
		e.post(func() {
			if tm.live {
				tm.live = false
				f()
			}
		})
	})
	return tm
}

// Stop cancels the callback; nil is a stopped timer.
func (t *Timer) Stop() {
	if t != nil && t.live {
		t.live = false
		t.t.Stop()
	}
}

// Active reports whether the callback is still pending.
func (t *Timer) Active() bool { return t != nil && t.live }
