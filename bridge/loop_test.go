package bridge_test

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/root"
	"github.com/Domktorymysli/vclu-loom/bridge"
	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// Bridge methods called on the loop (OnAttributeChanged, an Env.Run callback) run there
// instead of waiting for the loop they hold.
func TestCallsFromTheLoop(t *testing.T) {
	loop := make(chan func(), 256)
	go func() {
		for f := range loop {
			f()
		}
	}()
	const uid, other = "CLU212345678.DOU0001", "CLU212345678.DOU0002"
	var b *bridge.Bridge
	type seen struct {
		ep      uint16
		ok      bool
		devices []string
		remove  error
	}
	got := make(chan seen, 4)
	n, err := node.New(node.Config{Store: storage.NewMemory(), Clock: clock.Real(), Post: func(f func()) { loop <- f },
		Info: root.BasicInfo{VendorID: 0xFFF1, ProductID: 0x8000, UniqueID: "x"}, Passcode: 20202021, Discriminator: 3840,
		OnAttributeChanged: func(c endpoint.Change) {
			if b == nil || c.Endpoint < 2 || c.Quiet {
				return
			}
			ep, ok := b.Endpoint(uid)
			got <- seen{ep: ep, ok: ok, devices: b.Devices(), remove: b.Remove(other)}
		}})
	if err != nil {
		t.Fatal(err)
	}
	b, err = bridge.New(n, bridge.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var light *devices.OnOff
	for _, id := range []string{uid, other} {
		env, err := b.Env(id)
		if err != nil {
			t.Fatal(err)
		}
		d := devices.NewOnOffLight(env, devices.OnOffConfig{})
		if _, err := b.Add(bridge.Device{UniqueID: id, Name: id[len(id)-4:]}, d.Endpoint); err != nil {
			t.Fatal(err)
		}
		if light == nil {
			light = d
		}
	}
	if err := light.OnOff.Report(true); err != nil { // the change hook runs on the loop
		t.Fatal(err)
	}
	wait := func() seen {
		t.Helper()
		select {
		case s := <-got:
			return s
		case <-time.After(5 * time.Second): // only a deadlock gets here
			t.Fatal("the loop is blocked: a bridge call from OnAttributeChanged waits for itself")
			return seen{}
		}
	}
	s := wait()
	if s.ep != 2 || !s.ok || len(s.devices) != 2 || s.remove != nil {
		t.Fatalf("from OnAttributeChanged: endpoint %d %v, devices %v, Remove %v", s.ep, s.ok, s.devices, s.remove)
	}
	if d := b.Devices(); len(d) != 1 || d[0] != uid {
		t.Fatalf("after Remove on the loop: %v", d)
	}

	// An application callback queued with Env.Run runs on the loop too.
	done := make(chan []string, 1)
	if err := light.Env.Run(func() { done <- b.Devices() }); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-done:
		if len(d) != 1 {
			t.Fatalf("from Env.Run: %v", d)
		}
	case <-time.After(5 * time.Second): // only a deadlock gets here
		t.Fatal("the loop is blocked: a bridge call from Env.Run waits for itself")
	}
}
