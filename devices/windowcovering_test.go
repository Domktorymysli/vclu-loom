package devices

import (
	"testing"

	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
)

// coverConfig has callbacks that do nothing.
func coverConfig(tilt bool) WindowCoveringConfig {
	return WindowCoveringConfig{Tilt: tilt, GoToLift: func(uint16) error { return nil },
		GoToTilt: func(uint16) error { return nil }, Stop: func() error { return nil }}
}

// A covering without a callback for a motor it has would show a command's movement
// forever (review of PR #5): refused.
func TestWindowCoveringNeedsCallbacks(t *testing.T) {
	env, _, _ := et.Env(nil)
	noTilt := coverConfig(true)
	noTilt.GoToTilt = nil
	noStop := coverConfig(false)
	noStop.Stop = nil
	noLift := coverConfig(false)
	noLift.GoToLift = nil
	for name, c := range map[string]WindowCoveringConfig{"tilt": noTilt, "stop": noStop, "lift": noLift} {
		if _, err := NewWindowCovering(env, c); err == nil {
			t.Errorf("no %s callback accepted", name)
		}
	}
	liftOnly := coverConfig(false)
	liftOnly.GoToTilt = nil
	if _, err := NewWindowCovering(env, liftOnly); err != nil {
		t.Errorf("lift only without GoToTilt: %v", err)
	}
}
