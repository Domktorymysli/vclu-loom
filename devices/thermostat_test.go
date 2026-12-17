package devices

import (
	"testing"
	"time"

	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// FuzzThermostat sends arbitrary writes and commands from the network to every server of a
// Thermostat (heating, cooling only, both, both with Auto): nothing may panic, the user
// limits stay within the absolute ones and in order, the setpoints within the user limits,
// and with Auto the deadband holds between the limits and between the setpoints.
func FuzzThermostat(f *testing.F) {
	f.Add(uint8(0), uint8(3), uint8(0x12), []byte{0x05, 0x34, 0x08}, true)
	f.Add(uint8(0), uint8(3), uint8(0x15), []byte{0x01, 0x80}, true)
	f.Add(uint8(3), uint8(3), uint8(0x00), []byte{0x15, 0x24, 0x00, 0x02, 0x20, 0x01, 0x7F, 0x18}, false)
	f.Add(uint8(0), uint8(3), uint8(0x1C), []byte{0x04, 0x04}, true)
	f.Add(uint8(3), uint8(3), uint8(0x11), []byte{0x05, 0x34, 0x08}, true)
	f.Add(uint8(3), uint8(3), uint8(0x17), []byte{0x05, 0x98, 0x08}, true)
	f.Add(uint8(1), uint8(3), uint8(0x1B), []byte{0x04, 0x01}, true)
	f.Fuzz(func(t *testing.T, kind, server, id uint8, data []byte, write bool) {
		env, clk, _ := et.Env(nil)
		cfg := ThermostatConfig{RunningState: true, FanOnly: true}
		switch kind % 4 {
		case 1:
			cfg.CoolingOnly = true
		case 2:
			cfg.Cooling = true
		case 3:
			cfg.Auto = true
		}
		d, err := NewThermostat(env, cfg)
		if err != nil {
			t.Fatal(err)
		}
		servers := d.Clusters()
		c := servers[int(server)%len(servers)]
		r := tlv.NewReader(data)
		if r.Next() != nil {
			return
		}
		if write {
			_ = c.Write(et.Ctx(), uint32(id), im.Replace, r)
		} else {
			_, _ = c.Invoke(et.Ctx(), uint32(id), r)
		}
		clk.Advance(time.Hour)
		s := d.Thermostat
		ok := func(lo, v, hi int16) bool { return lo <= v && v <= hi }
		heat, cool := !cfg.CoolingOnly, cfg.CoolingOnly || cfg.Cooling || cfg.Auto
		if heat && (!ok(s.AbsMinHeatSetpointLimit(), s.MinHeatSetpointLimit(), s.MaxHeatSetpointLimit()) ||
			!ok(s.MinHeatSetpointLimit(), s.MaxHeatSetpointLimit(), s.AbsMaxHeatSetpointLimit()) ||
			!ok(s.MinHeatSetpointLimit(), s.OccupiedHeatingSetpoint(), s.MaxHeatSetpointLimit())) {
			t.Fatalf("heat limits %d..%d (abs %d..%d), setpoint %d", s.MinHeatSetpointLimit(), s.MaxHeatSetpointLimit(),
				s.AbsMinHeatSetpointLimit(), s.AbsMaxHeatSetpointLimit(), s.OccupiedHeatingSetpoint())
		}
		if cool && (!ok(s.AbsMinCoolSetpointLimit(), s.MinCoolSetpointLimit(), s.MaxCoolSetpointLimit()) ||
			!ok(s.MinCoolSetpointLimit(), s.MaxCoolSetpointLimit(), s.AbsMaxCoolSetpointLimit()) ||
			!ok(s.MinCoolSetpointLimit(), s.OccupiedCoolingSetpoint(), s.MaxCoolSetpointLimit())) {
			t.Fatalf("cool limits %d..%d (abs %d..%d), setpoint %d", s.MinCoolSetpointLimit(), s.MaxCoolSetpointLimit(),
				s.AbsMinCoolSetpointLimit(), s.AbsMaxCoolSetpointLimit(), s.OccupiedCoolingSetpoint())
		}
		if db := int16(s.MinSetpointDeadBand()) * 10; cfg.Auto && (s.MaxCoolSetpointLimit()-s.MaxHeatSetpointLimit() < db ||
			s.MinCoolSetpointLimit()-s.MinHeatSetpointLimit() < db || s.OccupiedCoolingSetpoint()-s.OccupiedHeatingSetpoint() < db) {
			t.Fatalf("deadband %d broken: heat %d..%d @%d, cool %d..%d @%d", db, s.MinHeatSetpointLimit(), s.MaxHeatSetpointLimit(),
				s.OccupiedHeatingSetpoint(), s.MinCoolSetpointLimit(), s.MaxCoolSetpointLimit(), s.OccupiedCoolingSetpoint())
		}
	})
}
