package endpoint

import (
	"errors"
	"testing"
)

// Pending: a value sent and not returned, also while a newer one replaced it; not after a
// failure. Nothing else about the outlet changes.
func TestOutletPending(t *testing.T) {
	m := &manual{}
	env := newEnv(1)
	env.Go = m.Go
	fail := false
	o := NewOutlet(env, "x", func(uint8) error {
		if fail {
			return errors.New("x")
		}
		return nil
	})
	if o.Pending() {
		t.Fatal("pending before any value")
	}
	o.Send(1)
	o.Send(2)
	if !o.Pending() {
		t.Fatal("not pending after Send")
	}
	m.runLIFO()
	if o.Pending() {
		t.Fatal("pending after the function returned")
	}
	fail = true
	o.Send(3)
	m.runLIFO()
	if o.Pending() {
		t.Fatal("pending after a failure")
	}
	var nilOutlet *Outlet[bool]
	if nilOutlet.Pending() || NewOutlet[bool](env, "none", nil).Pending() {
		t.Error("an outlet without a function is never pending")
	}
}
