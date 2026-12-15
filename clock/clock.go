// Package clock is the injected time source of the stack (architecture,
// design decision 1): Real for production, Fake for tests that never sleep.
package clock

import (
	"sort"
	"sync"
	"time"
)

// Clock gives the current time and runs a function after a delay.
type Clock interface {
	Now() time.Time
	// AfterFunc calls f after d. With Real, f runs on its own goroutine, so
	// a node loop posts it to itself; Fake runs f inside Advance.
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer is a pending AfterFunc call.
type Timer interface {
	// Stop cancels the call and reports whether it was still pending.
	Stop() bool
}

// Real returns the system clock.
func Real() Clock { return realClock{} }

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Fake is a manual clock. Time moves only in Advance and Set, which run the
// due callbacks in deadline order (ties in scheduling order) on the caller's goroutine.
type Fake struct {
	mu     sync.Mutex
	now    time.Time
	seq    uint64
	timers []*fakeTimer
}

type fakeTimer struct {
	c   *Fake
	at  time.Time
	seq uint64
	f   func()
}

// NewFake returns a fake clock set to start.
func NewFake(start time.Time) *Fake { return &Fake{now: start} }

// Now returns the fake time.
func (c *Fake) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// AfterFunc schedules f at Now()+d; d <= 0 runs it at the next Advance.
func (c *Fake) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d < 0 {
		d = 0
	}
	c.seq++
	t := &fakeTimer{c: c, at: c.now.Add(d), seq: c.seq, f: f}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	c := t.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, x := range c.timers {
		if x == t {
			c.timers = append(c.timers[:i], c.timers[i+1:]...)
			return true
		}
	}
	return false
}

// Advance moves the clock forward by d, running every callback due by then.
// Callbacks may schedule more; those due within d run too.
func (c *Fake) Advance(d time.Duration) {
	c.Set(c.Now().Add(d))
}

// Set moves the clock to t (never backwards), running due callbacks.
func (c *Fake) Set(t time.Time) {
	for {
		c.mu.Lock()
		if t.Before(c.now) {
			t = c.now
		}
		next := c.earliest()
		if next < 0 || c.timers[next].at.After(t) {
			c.now = t
			c.mu.Unlock()
			return
		}
		x := c.timers[next]
		c.timers = append(c.timers[:next], c.timers[next+1:]...)
		if x.at.After(c.now) {
			c.now = x.at
		}
		c.mu.Unlock()
		x.f()
	}
}

func (c *Fake) earliest() int {
	best := -1
	for i, x := range c.timers {
		if best < 0 || x.at.Before(c.timers[best].at) || (x.at.Equal(c.timers[best].at) && x.seq < c.timers[best].seq) {
			best = i
		}
	}
	return best
}

// Pending returns the deadlines of the scheduled callbacks, earliest first.
func (c *Fake) Pending() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]time.Time, len(c.timers))
	for i, x := range c.timers {
		out[i] = x.at
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}
