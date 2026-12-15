// Package failsafe is the Fail-Safe Context of the General Commissioning
// cluster (spec 11.10.7.2.1): the fail-safe timer with its cumulative limit, the
// fabric it is scoped to and which commissioning commands ran under it. The
// cleanup on expiry belongs to the caller (OnExpire). connectedhomeip
// counterpart: src/app/FailSafeContext. CONFORMANCE.md lists the official tests.
//
// A Context is not safe for concurrent use: the node loop owns it.
package failsafe

import (
	"errors"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
)

// ErrZero is returned by Arm for a zero duration; disarming is Expire's job (11.10.7.2).
var ErrZero = errors.New("failsafe: zero expiry")

// Context is a Fail-Safe Context.
type Context struct {
	clk  clock.Clock
	post func(func())
	// MaxCumulative bounds the context's lifetime (BasicCommissioningInfo MaxCumulativeFailsafeSeconds).
	MaxCumulative time.Duration
	// OnExpire runs the cleanup steps of 11.10.7.2.2 when a timer fires or Expire is called;
	// the context is already disarmed. It gets the state the context had.
	OnExpire func(State)

	armed      bool
	timer      clock.Timer
	cumulative clock.Timer
	state      State
}

// State is what a context records while armed (11.10.7.2.1).
type State struct {
	Fabric         uint8 // accessing fabric of ArmFailSafe, then the fabric of AddNOC or UpdateNOC
	AddNOC         bool
	UpdateNOC      bool
	AddTrustedRoot bool
	CSRForUpdate   bool
}

// New returns a disarmed context; post runs timer callbacks on the node loop (nil: directly).
func New(clk clock.Clock, post func(func()), maxCumulative time.Duration) *Context {
	if post == nil {
		post = func(f func()) { f() }
	}
	return &Context{clk: clk, post: post, MaxCumulative: maxCumulative}
}

// Arm arms the timer for d, or re-arms a running one; the first arming starts the
// cumulative timer, which re-arming never extends (11.10.7.2.1).
func (c *Context) Arm(fabric uint8, d time.Duration) error {
	if d <= 0 {
		return ErrZero
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	if !c.armed {
		c.armed = true
		c.state = State{Fabric: fabric}
		if c.MaxCumulative > 0 {
			c.cumulative = c.clk.AfterFunc(c.MaxCumulative, func() { c.post(c.Expire) })
		}
	}
	c.timer = c.clk.AfterFunc(d, func() { c.post(c.Expire) })
	return nil
}

// Disarm stops the timers and forgets the state, without cleanup (CommissioningComplete).
func (c *Context) Disarm() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.cumulative != nil {
		c.cumulative.Stop()
		c.cumulative = nil
	}
	c.armed = false
	c.state = State{}
}

// Expire disarms and runs OnExpire with the state the context had (11.10.7.2.2).
func (c *Context) Expire() {
	if !c.armed {
		return
	}
	s := c.state
	c.Disarm()
	if c.OnExpire != nil {
		c.OnExpire(s)
	}
}

// Armed reports whether the fail-safe is armed.
func (c *Context) Armed() bool { return c.armed }

// ArmedFor reports whether the fail-safe is armed for this fabric.
func (c *Context) ArmedFor(fabric uint8) bool { return c.armed && c.state.Fabric == fabric }

// State returns the recorded state.
func (c *Context) State() State { return c.state }

// AddNOCInvoked records a successful AddNOC: the context now belongs to its new fabric.
func (c *Context) AddNOCInvoked(fabric uint8) {
	c.state.AddNOC = true
	c.state.Fabric = fabric
}

// UpdateNOCInvoked records a successful UpdateNOC.
func (c *Context) UpdateNOCInvoked() { c.state.UpdateNOC = true }

// AddTrustedRootInvoked records a successful AddTrustedRootCertificate.
func (c *Context) AddTrustedRootInvoked() { c.state.AddTrustedRoot = true }

// SetCSRForUpdate records whether the last CSRRequest was for UpdateNOC.
func (c *Context) SetCSRForUpdate(v bool) { c.state.CSRForUpdate = v }

// NOCInvoked reports AddNOC or UpdateNOC under this context.
func (s State) NOCInvoked() bool { return s.AddNOC || s.UpdateNOC }
