package thermostat

// Reverts after failed callbacks with AUTO (review of the cooling change): a revert neither
// sends nor confirms and never moves the other setpoint, so two failing callbacks cannot drive
// each other forever; and a random mix of writes, reports and steps with failing callbacks,
// run in a random order, keeps the setpoints valid and settles.

import (
	"math/rand/v2"
	"testing"

	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// counting builds an AUTO thermostat whose callbacks fail while fail() says so, at most 50
// times each (a loop then ends instead of overflowing the stack); calls counts them.
func counting(t *testing.T, fail func(cool bool) bool) (*Server, *int) {
	t.Helper()
	env, _, _ := et.Env(nil)
	calls := 0
	cb := func(cool bool) func(int16) error {
		return func(int16) error {
			calls++
			if calls < 100 && fail(cool) {
				return errNoAnswer
			}
			return nil
		}
	}
	s, err := New(env, Config{Features: allAuto, SetHeatingSetpoint: cb(false), SetCoolingSetpoint: cb(true)})
	if err != nil {
		t.Fatal(err)
	}
	calls = 0
	return s, &calls
}

// Both callbacks failing: a reported heating setpoint pushes the cooling one, whose callback
// fails; its revert stays a deadband above the heating one and sends nothing.
func TestRevertPingPongBothFailing(t *testing.T) {
	s, calls := counting(t, func(bool) bool { return true })
	_ = s.ReportHeatingSetpoint(2500)
	if *calls != 1 || s.sp.heatSP != 2500 || s.sp.coolSP != 2700 || !s.sp.valid() {
		t.Fatalf("%d callbacks, heat %d cool %d", *calls, s.sp.heatSP, s.sp.coolSP)
	}
}

// The heating callback took 2500, then the device went offline: a reported cooling setpoint
// pushes the heating one, its callback fails, and the revert does not push the cooling one back.
func TestRevertPingPongAfterOffline(t *testing.T) {
	offline := false
	s, calls := counting(t, func(bool) bool { return offline })
	if err := s.SetOccupiedHeatingSetpoint(2500); err != nil || s.sp.coolSP != 2700 {
		t.Fatalf("%v, cool %d", err, s.sp.coolSP)
	}
	offline, *calls = true, 0
	_ = s.ReportCoolingSetpoint(2400)
	if *calls != 1 || s.sp.heatSP != 2200 || s.sp.coolSP != 2400 || !s.sp.valid() {
		t.Fatalf("%d callbacks, heat %d cool %d", *calls, s.sp.heatSP, s.sp.coolSP)
	}
}

// A heating write the device took pushes the cooling setpoint, whose callback fails: the
// revert keeps the cooling setpoint a deadband above and leaves the heating one where the
// device has it.
func TestRevertKeepsSuccessfulWrite(t *testing.T) {
	s, _ := counting(t, func(cool bool) bool { return cool })
	if err := s.SetOccupiedHeatingSetpoint(2500); err != nil {
		t.Fatal(err)
	}
	if s.sp.heatSP != 2500 || s.sp.coolSP != 2700 {
		t.Fatalf("heat %d cool %d", s.sp.heatSP, s.sp.coolSP)
	}
}

// A revert clamped into new limits is not what the device accepted: a later failure reverts
// to the value the device last took (clamped again if needed), not to the clamped one.
func TestRevertDoesNotConfirm(t *testing.T) {
	f := heating(t)
	_ = f.s.ReportHeatingSetpoint(2000)
	f.setptErr = errNoAnswer
	wantStatus(t, "min 2200", f.writeInt(tc.AttributeMinHeatSetpointLimit, 2200), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2200) // clamped revert
	wantStatus(t, "min 700", f.writeInt(tc.AttributeMinHeatSetpointLimit, 700), im.Success)
	wantStatus(t, "heat 2500", f.writeInt(tc.AttributeOccupiedHeatingSetpoint, 2500), im.Success)
	f.is(tc.AttributeOccupiedHeatingSetpoint, 2000)
}

// R-LIM with failing outputs, cooling: a limit write clamps the cooling setpoint and drives
// it; when the device refuses it, the revert keeps it inside the new limits, and a Lower
// step from there never raises it (as TestEdgeLimitWriteFailedSetpoint for heating).
func TestEdgeLimitWriteFailedCoolSetpoint(t *testing.T) {
	f := withFeatures(t, tc.FeatureCooling)
	f.coolErr = errNoAnswer
	_ = f.s.ReportCoolingSetpoint(2600)
	wantStatus(t, "min 2800", f.writeInt(tc.AttributeMinCoolSetpointLimit, 2800), im.Success)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2800)
	_ = f.s.ReportCoolingSetpoint(3100)
	wantStatus(t, "max 2900", f.writeInt(tc.AttributeMaxCoolSetpointLimit, 2900), im.Success)
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2900)
	_ = f.s.ReportCoolingSetpoint(2850)
	if err := f.raiseLower(tc.SetpointRaiseLowerModeCool, -1); err == nil {
		t.Fatal("failing output answered SUCCESS")
	}
	f.is(tc.AttributeOccupiedCoolingSetpoint, 2850)
}

// Auto is allowed with any sequence (CHIP SetSystemMode, matter.js); a sequence written while
// in Auto is accepted, and a stored Auto under a cooling sequence comes back.
func TestAutoAnySequence(t *testing.T) {
	f := newFixture(t, Config{Features: allAuto}, nil)
	wantStatus(t, "CoolingOnly", f.writeUint(tc.AttributeControlSequenceOfOperation, uint64(tc.ControlSequenceOfOperationCoolingOnly)), im.Success)
	wantStatus(t, "Auto", f.writeUint(tc.AttributeSystemMode, uint64(tc.SystemModeAuto)), im.Success)
	wantStatus(t, "HeatingOnly in Auto", f.writeUint(tc.AttributeControlSequenceOfOperation, uint64(tc.ControlSequenceOfOperationHeatingOnly)), im.Success)
	f.s.Stop()
	g := newFixture(t, Config{Features: allAuto}, f.env.Store)
	g.is(tc.AttributeSystemMode, int64(tc.SystemModeAuto))
	g.is(tc.AttributeControlSequenceOfOperation, int64(tc.ControlSequenceOfOperationHeatingOnly))
}

// Each absolute limit 0 takes its own default, cooling too; limits that put the deadband past
// the int16 temperature range are refused.
func TestConfigLimitDefaultsCooling(t *testing.T) {
	f := newFixture(t, Config{Features: tc.FeatureCooling, AbsMaxCool: 2800}, nil)
	f.is(tc.AttributeAbsMinCoolSetpointLimit, DefaultAbsMinCool)
	f.is(tc.AttributeAbsMaxCoolSetpointLimit, 2800)
	f = newFixture(t, Config{Features: tc.FeatureCooling, AbsMinCool: 1800}, nil)
	f.is(tc.AttributeAbsMinCoolSetpointLimit, 1800)
	f.is(tc.AttributeAbsMaxCoolSetpointLimit, DefaultAbsMaxCool)
	env, _, _ := et.Env(nil)
	for name, cfg := range map[string]Config{
		"heat max + deadband": {Features: allAuto, AbsMaxHeat: 32767, AbsMaxCool: 32767},
		"cool min - deadband": {Features: allAuto, AbsMinHeat: -27315, AbsMinCool: -27315},
	} {
		if _, err := New(env, cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Writes, reports and SetpointRaiseLower in random order, with callbacks failing at random and
// the Driver's work and the loop hand-offs run in a random order: the setpoints stay valid
// after every step, and once nothing new comes in the callbacks settle.
func TestRevertRandomQueued(t *testing.T) {
	for _, feat := range []tc.Feature{allAuto, heatCool, tc.FeatureCooling, tc.FeatureHeating} {
		for seed := uint64(1); seed <= 20; seed++ {
			rng := rand.New(rand.NewPCG(seed, uint64(feat)))
			env, _, _ := et.Env(nil)
			var queue []func()
			env.Go = func(f func()) { queue = append(queue, f) }
			env.Post = func(f func()) { queue = append(queue, f) }
			calls := 0
			cb := func(int16) error {
				calls++
				if rng.IntN(3) == 0 {
					return errNoAnswer
				}
				return nil
			}
			s, err := New(env, Config{Features: feat, SetHeatingSetpoint: cb, SetCoolingSetpoint: cb})
			if err != nil {
				t.Fatal(err)
			}
			step := func() {
				i := rng.IntN(len(queue))
				f := queue[i]
				queue = append(queue[:i], queue[i+1:]...)
				f()
			}
			attrs := []tc.AttributeID{tc.AttributeOccupiedHeatingSetpoint, tc.AttributeOccupiedCoolingSetpoint,
				tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit,
				tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit}
			for i := 0; i < 400; i++ {
				v := int16(rng.IntN(3000) + 500)
				switch rng.IntN(5) {
				case 0, 1:
					a := attrs[rng.IntN(len(attrs))]
					_ = s.Write(et.Ctx(), uint32(a), im.Replace, temperatureReader(v))
				case 2:
					_ = s.ReportHeatingSetpoint(v)
				case 3:
					_ = s.ReportCoolingSetpoint(v)
				case 4:
					_ = s.raiseLower(tc.SetpointRaiseLowerRequest{Mode: tc.SetpointRaiseLowerModeEnum(rng.IntN(3)), Amount: int8(rng.IntN(81) - 40)})
				}
				for n := rng.IntN(4); n > 0 && len(queue) > 0; n-- {
					step()
				}
				if !s.sp.valid() {
					t.Fatalf("features %#x seed %d step %d: invalid %+v", feat, seed, i, s.sp)
				}
			}
			calls = 0
			for len(queue) > 0 {
				step()
				if !s.sp.valid() {
					t.Fatalf("features %#x seed %d: invalid while draining %+v", feat, seed, s.sp)
				}
				if calls > 50 {
					t.Fatalf("features %#x seed %d: %d callbacks after the last change, not settling", feat, seed, calls)
				}
			}
		}
	}
}

func temperatureReader(v int16) *tlv.Reader {
	w := tlv.NewWriter()
	w.Int(tlv.Anonymous(), int64(v))
	b, _ := w.Bytes()
	r := tlv.NewReader(b)
	_ = r.Next()
	return r
}
