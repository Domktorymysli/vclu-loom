package node_test

import (
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/devices"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/storage"
)

func loopNode(t *testing.T, store storage.Store, onChange func(endpoint.Change)) (*node.Node, chan func()) {
	t.Helper()
	loop := make(chan func(), 16)
	go func() {
		for f := range loop {
			f()
		}
	}()
	t.Cleanup(func() { close(loop) })
	n, err := node.New(node.Config{Store: store, Clock: clock.NewFake(time.Unix(0, 0)), Post: func(f func()) { loop <- f },
		Info: info(), Passcode: stacktest.Passcode, Discriminator: 3840, Salt: stacktest.Salt, OnAttributeChanged: onChange})
	if err != nil {
		t.Fatal(err)
	}
	return n, loop
}

// Do from another goroutine while the loop runs a function waits for it; run with -race.
func TestDoFromOtherGoroutineWaitsForBusyLoop(t *testing.T) {
	n, loop := loopNode(t, storage.NewMemory(), nil)
	var busy atomic.Bool
	started, release := make(chan struct{}), make(chan struct{})
	n.Env(1).Post(func() { // node code on the loop
		busy.Store(true)
		close(started)
		<-release
		busy.Store(false)
	})
	<-started
	var returned atomic.Bool
	go func() { // release the loop once Do has posted (a buggy Do runs inline first)
		for len(loop) == 0 && !returned.Load() {
			runtime.Gosched()
		}
		close(release)
	}()
	var inside bool
	_ = n.Do(func() error { inside = busy.Load(); return nil })
	returned.Store(true)
	if inside {
		t.Fatal("Do ran inside the busy function")
	}
}

// Remove of an endpoint from OnAttributeChanged, while its server is changing an
// attribute, leaves none of its state stored: a reused ID starts clean.
func TestRemoveFromChangeHookLeavesNoState(t *testing.T) {
	store := storage.NewMemory()
	var n *node.Node
	removed := make(chan error, 1)
	n, _ = loopNode(t, store, func(c endpoint.Change) {
		if c.Endpoint == 1 {
			removed <- n.Remove(1)
		}
	})
	env := n.Env(1)
	env.Go = func(f func()) { f() }
	l := devices.NewOnOffLight(env, devices.OnOffConfig{})
	if err := n.Add(l.Endpoint); err != nil {
		t.Fatal(err)
	}
	if err := l.OnOff.Report(true); err != nil {
		t.Fatal(err)
	}
	if err := <-removed; err != nil {
		t.Fatal(err)
	}
	_ = n.Do(func() error { return nil }) // the rest of the change ran
	keys, _ := store.Keys()
	for _, k := range keys {
		if strings.HasPrefix(k, endpoint.AttrPrefix(1)) {
			t.Errorf("stored after Remove: %s", k)
		}
	}
}

// CASESessions never waits for the loop: from the application's own loop code (outside the
// node's Post wrapper) and after Close with the loop gone it answers instead of hanging.
func TestCASESessionsNeverBlocks(t *testing.T) {
	n, loop := loopNode(t, storage.NewMemory(), nil)
	got := make(chan int, 1)
	loop <- func() { got <- n.CASESessions() } // the application's select, not node code
	if c := <-got; c != 0 {
		t.Fatalf("CASESessions = %d", c)
	}
	_ = n.Do(func() error { n.Close(); return nil })
	if c := n.CASESessions(); c != 0 {
		t.Fatalf("after Close: %d", c)
	}
}
