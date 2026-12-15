package bridge_test

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/Domktorymysli/vclu-loom/bridge"
	"github.com/Domktorymysli/vclu-loom/devices"
)

// addLights adds n Dimmable Lights to r's bridge.
func addLights(t testing.TB, r *rig, n int) {
	for i := range n {
		uid := fmt.Sprintf("CLU212345678.DIM%04d", i)
		env, err := r.b.Env(uid)
		if err != nil {
			t.Fatal(err)
		}
		l := devices.NewDimmableLight(env, devices.LightConfig{})
		if _, err := r.b.Add(bridge.Device{UniqueID: uid, Name: fmt.Sprintf("Light %d", i)}, l.Endpoint); err != nil {
			t.Fatal(err)
		}
	}
}

// 100 devices: bounded allocation per device and live heap. Measured on arm64 (memory
// store): about 30 KB allocated, 5 KB live, 350 allocations per Dimmable Light; the
// bounds leave room for growth and catch a quadratic Add.
func TestHundredDevices(t *testing.T) {
	r := newRig(t, bridge.Config{})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	addLights(t, r, 100)
	runtime.GC()
	runtime.ReadMemStats(&after)
	perAlloc := (after.TotalAlloc - before.TotalAlloc) / 100
	perLive := int64(after.HeapAlloc-before.HeapAlloc) / 100
	t.Logf("per device: %d B allocated, %d B live, %d allocations", perAlloc, perLive, (after.Mallocs-before.Mallocs)/100)
	if perAlloc > 128<<10 || perLive > 32<<10 {
		t.Errorf("per device: %d B allocated, %d B live", perAlloc, perLive)
	}
	if len(r.b.Devices()) != 100 || len(r.list(1, 3)) != 100 {
		t.Error("not 100 devices in the PartsList")
	}
}
