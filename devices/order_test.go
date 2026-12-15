package devices

import (
	"fmt"
	"slices"
	"testing"

	lc "github.com/Domktorymysli/vclu-loom/clusters/levelcontrol"
	"github.com/Domktorymysli/vclu-loom/clusters/onoff"
	"github.com/Domktorymysli/vclu-loom/dm"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
)

// After Off the level restore (OnLevel null) must not reach the lamp after the off:
// on a dimmer, setting a level turns the lamp on. The workers run newest first here,
// so outputs on separate workers would arrive out of order.
func TestOutputsInCommandOrder(t *testing.T) {
	env, _, _ := et.Env(nil)
	var work []func()
	env.Go = func(f func()) { work = append(work, f) }
	var got []string
	l := NewDimmableLight(env, LightConfig{
		SetOn:    func(on bool) error { got = append(got, fmt.Sprint("on=", on)); return nil },
		SetLevel: func(v uint8) error { got = append(got, fmt.Sprint("level=", v)); return nil },
	})
	run := func() {
		for len(work) > 0 {
			f := work[len(work)-1]
			work = work[:len(work)-1]
			f()
		}
	}
	run()
	_, _ = et.Invoke(l.OnOff, uint32(onoff.CommandOn), nil)
	_ = l.Level.MoveToLevel(200, dm.NonNull[uint16](0), lc.OptionsExecuteIfOff, lc.OptionsExecuteIfOff)
	run()
	got = nil
	_, _ = et.Invoke(l.OnOff, uint32(onoff.CommandOff), nil)
	run()
	if len(got) == 0 || got[len(got)-1] != "on=false" || !slices.Contains(got, "level=200") {
		t.Errorf("outputs after Off: %v", got)
	}
}
