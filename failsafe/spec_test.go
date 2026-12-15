package failsafe

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/clock"
)

// 11.10.7.2: expiry runs the cleanup once with the recorded state; re-arming moves
// the deadline; the cumulative timer is not extended by re-arming (11.10.7.2.1).
func TestSpecExpiry(t *testing.T) {
	clk := clock.NewFake(epoch)
	var got []State
	c := New(clk, nil, 10*time.Second)
	c.OnExpire = func(s State) { got = append(got, s) }
	_ = c.Arm(0, 3*time.Second)
	c.AddNOCInvoked(5)
	clk.Advance(2 * time.Second)
	_ = c.Arm(5, 3*time.Second) // re-arm
	clk.Advance(2 * time.Second)
	if len(got) != 0 || !c.Armed() {
		t.Fatal("expired before the re-armed deadline")
	}
	clk.Advance(time.Second)
	if len(got) != 1 || !got[0].AddNOC || got[0].Fabric != 5 || c.Armed() {
		t.Fatalf("%+v", got)
	}
	// Cumulative limit: re-arming every 4 s does not pass 10 s.
	got = nil
	_ = c.Arm(1, 5*time.Second)
	for range 3 {
		clk.Advance(4 * time.Second)
		if c.Armed() {
			_ = c.Arm(1, 5*time.Second)
		}
	}
	if len(got) != 1 {
		t.Fatalf("cumulative expiry: %d", len(got))
	}
	if len(clk.Pending()) != 0 {
		t.Fatal("timers left")
	}
	if c.Arm(1, 0) == nil {
		t.Fatal("zero arm accepted")
	}
	c.Expire() // not armed: nothing
	if len(got) != 1 {
		t.Fatal("expire while disarmed ran cleanup")
	}
}
