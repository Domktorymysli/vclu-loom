package devices

import (
	"testing"
	"time"

	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// FuzzThermostat sends arbitrary writes and commands from the network to every server of a
// Thermostat: nothing may panic, the user limits stay within the absolute ones and in
// order, and the setpoint within the user limits.
func FuzzThermostat(f *testing.F) {
	f.Add(uint8(3), uint8(0x12), []byte{0x05, 0x34, 0x08}, true)
	f.Add(uint8(3), uint8(0x15), []byte{0x01, 0x80}, true)
	f.Add(uint8(3), uint8(0x00), []byte{0x15, 0x24, 0x00, 0x00, 0x20, 0x01, 0x7F, 0x18}, false)
	f.Add(uint8(3), uint8(0x1C), []byte{0x04, 0x04}, true)
	f.Fuzz(func(t *testing.T, server, id uint8, data []byte, write bool) {
		env, clk, _ := et.Env(nil)
		d, err := NewThermostat(env, ThermostatConfig{RunningState: true})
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
		if s.MinHeatSetpointLimit() < s.AbsMinHeatSetpointLimit() || s.MaxHeatSetpointLimit() > s.AbsMaxHeatSetpointLimit() ||
			s.MinHeatSetpointLimit() > s.MaxHeatSetpointLimit() ||
			s.OccupiedHeatingSetpoint() < s.MinHeatSetpointLimit() || s.OccupiedHeatingSetpoint() > s.MaxHeatSetpointLimit() {
			t.Fatalf("limits %d..%d (abs %d..%d), setpoint %d", s.MinHeatSetpointLimit(), s.MaxHeatSetpointLimit(),
				s.AbsMinHeatSetpointLimit(), s.AbsMaxHeatSetpointLimit(), s.OccupiedHeatingSetpoint())
		}
	})
}
