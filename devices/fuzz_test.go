package devices

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/bridgedinfo"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// FuzzLight sends arbitrary command fields and attribute values from the network to
// every server of a Dimmable Light, then lets transitions run: nothing may panic and
// CurrentLevel stays within MinLevel..MaxLevel.
func FuzzLight(f *testing.F) {
	f.Add(uint8(3), uint8(0), []byte{0x15, 0x24, 0x00, 0x80, 0x24, 0x01, 0x0A, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, false)
	f.Add(uint8(2), uint8(0x42), []byte{0x15, 0x24, 0x00, 0x00, 0x25, 0x01, 0xFF, 0xFF, 0x25, 0x02, 0x10, 0x00, 0x18}, false)
	f.Add(uint8(4), uint8(0x00), []byte{0x15, 0x24, 0x00, 0x01, 0x2C, 0x03, 0x01, 0x61, 0x36, 0x04, 0x18, 0x18}, false)
	f.Add(uint8(3), uint8(0x0F), []byte{0x04, 0x01}, true)
	f.Fuzz(func(t *testing.T, server, id uint8, data []byte, write bool) {
		env, clk, _ := et.Env(nil)
		l := NewDimmableLight(env, LightConfig{})
		servers := []im.Cluster{l.Identify, l.Groups, l.OnOff, l.Level, l.Scenes}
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
		if v, ok := l.Level.CurrentLevel().Get(); ok && (v < l.Level.MinLevel() || v > l.Level.MaxLevel()) {
			t.Fatalf("CurrentLevel %d", v)
		}
	})
}

// FuzzColorLight sends two arbitrary commands or writes from the network to the servers of
// an Extended Color Light, letting time pass between them: nothing may panic and the color
// stays within its attribute ranges (Color Control 3.2.7).
func FuzzColorLight(f *testing.F) {
	f.Add(uint8(4), uint8(0x06), []byte{0x15, 0x24, 0x00, 0x64, 0x24, 0x01, 0xC8, 0x24, 0x02, 0x0A, 0x24, 0x03, 0x00, 0x24, 0x04, 0x00, 0x18}, uint8(0x0A), []byte{0x15, 0x25, 0x00, 0xFF, 0xFE, 0x24, 0x01, 0x05, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, false)
	f.Add(uint8(4), uint8(0x01), []byte{0x15, 0x24, 0x00, 0x03, 0x24, 0x01, 0xFF, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, uint8(0x08), []byte{0x15, 0x24, 0x00, 0x7F, 0x34, 0x01, 0x80, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x18}, false)
	f.Add(uint8(4), uint8(0x0F), []byte{0x04, 0x01}, uint8(0x4B), []byte{0x15, 0x24, 0x00, 0x01, 0x25, 0x01, 0xFF, 0xFF, 0x24, 0x02, 0x00, 0x24, 0x03, 0x00, 0x24, 0x04, 0x00, 0x24, 0x05, 0x00, 0x18}, true)
	f.Fuzz(func(t *testing.T, server, id uint8, data []byte, id2 uint8, data2 []byte, write bool) {
		env, clk, _ := et.Env(nil)
		l := NewExtendedColorLight(env, ColorLightConfig{})
		servers := []im.Cluster{l.Identify, l.Groups, l.OnOff, l.Level, l.Color, l.Scenes}
		c := servers[int(server)%len(servers)]
		for i, b := range [][]byte{data, data2} {
			r := tlv.NewReader(b)
			if r.Next() != nil {
				continue
			}
			cmd := uint32(id)
			if i == 1 {
				cmd = uint32(id2)
			}
			if write && i == 0 {
				_ = c.Write(et.Ctx(), cmd, im.Replace, r)
			} else {
				_, _ = c.Invoke(et.Ctx(), cmd, r)
			}
			clk.Advance(1500 * time.Millisecond)
		}
		clk.Advance(time.Hour)
		col := l.Color.Color()
		if col.Hue > 254 || col.Saturation > 254 || col.X > 0xFEFF || col.Y > 0xFEFF ||
			col.Mode == 2 && (col.Mireds < 153 || col.Mireds > 500) || col.Mode > 2 {
			t.Fatalf("color %+v", col)
		}
	})
}

// FuzzBridgeDevices sends arbitrary writes and commands from the network to every
// server of the M3 devices, a window covering and a Bridged Device Basic Information
// server; nothing may panic, a NodeLabel never exceeds 32 bytes and a covering's
// targets stay within 0..10000.
func FuzzBridgeDevices(f *testing.F) {
	f.Add(uint8(0), uint8(5), []byte{0x0C, 0x03, 'a', 'b', 'c'}, true)
	f.Add(uint8(1), uint8(0), []byte{0x15, 0x18}, false)
	f.Add(uint8(3), uint8(0x80), []byte{0x15, 0x26, 0x00, 0x10, 0x27, 0x00, 0x00, 0x26, 0x01, 0x30, 0x75, 0x00, 0x00, 0x18}, false)
	f.Add(uint8(20), uint8(0x05), []byte{0x15, 0x25, 0x00, 0x10, 0x27, 0x18}, false) // GoToLiftPercentage 10000
	f.Add(uint8(20), uint8(0x17), []byte{0x04, 0x0F}, true)                          // Mode
	f.Fuzz(func(t *testing.T, server, id uint8, data []byte, write bool) {
		env, clk, _ := et.Env(nil)
		temp, _ := NewTemperatureSensor(env, SensorConfig{})
		hum, _ := NewHumiditySensor(env, SensorConfig{})
		sw, _ := NewGenericSwitch(env, SensorConfig{})
		cover, err := NewWindowCovering(env, coverConfig(true))
		if err != nil {
			t.Fatal(err)
		}
		lux, err := NewLightSensor(env, LightSensorConfig{MinLux: 1, MaxLux: 1e5})
		if err != nil {
			t.Fatal(err)
		}
		info, err := bridgedinfo.New(env, bridgedinfo.Config{UniqueID: "u"})
		if err != nil {
			t.Fatal(err)
		}
		var servers []im.Cluster
		for _, e := range []*endpoint.Endpoint{temp.Endpoint, hum.Endpoint, sw.Endpoint,
			NewContactSensor(env, SensorConfig{}).Endpoint, NewOccupancySensor(env, SensorConfig{}).Endpoint,
			NewOnOffPlugInUnit(env, OnOffConfig{}).Endpoint, cover.Endpoint, lux.Endpoint} {
			servers = append(servers, e.Clusters()...)
		}
		servers = append(servers, info)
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
		if len(info.NodeLabel()) > bridgedinfo.MaxString {
			t.Fatalf("NodeLabel of %d bytes", len(info.NodeLabel()))
		}
		for _, v := range []dm.Nullable[uint16]{cover.Covering.TargetLift(), cover.Covering.TargetTilt()} {
			if x, ok := v.Get(); ok && x > 10000 {
				t.Fatalf("target %d", x)
			}
		}
	})
}
