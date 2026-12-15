package main

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
	"github.com/Domktorymysli/vclu-loom/node"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// SIGUSR2 and the app pipe change the set from different goroutines; the plug map must
// agree with the bridge afterwards (and -race sees no race on it).
func TestBridgeSetChangesConcurrently(t *testing.T) {
	loop := make(chan func(), 64)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case f := <-loop:
				f()
			case <-stop:
				return
			}
		}
	}()
	n, err := node.New(node.Config{Store: storage.NewMemory(), Clock: clock.Real(), Post: func(f func()) { loop <- f },
		Passcode: 20202021, Discriminator: 3840, BuildTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	d, err := newDUTBridge(n, func(string, ...any) {}, lightOpts{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(2)
		go func() { defer wg.Done(); d.toggleExtra() }()
		go func() {
			defer wg.Done()
			name := "AddPlug"
			if i%2 == 1 {
				name = "Remove"
			}
			_ = d.run(pipeCommand{Name: name, UniqueID: "x", Label: "X"})
		}()
	}
	wg.Wait()
	var plugs []string
	for uid := range d.plugs {
		plugs = append(plugs, uid)
	}
	slices.Sort(plugs)
	var exposed []string
	for _, uid := range d.br.Devices() {
		if slices.Contains([]string{"plug-1", "light-1", "extra", "x"}, uid) {
			exposed = append(exposed, uid)
		}
	}
	if !slices.Equal(plugs, exposed) {
		t.Errorf("plug map %v, bridge %v", plugs, exposed)
	}
}
