package fancontrol

import (
	"testing"

	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	et "github.com/Domktorymysli/vclu-loom/endpoint/endpointtest"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/tlv"
)

// FuzzFan sends arbitrary writes and Step commands from the network; nothing may panic and
// the attributes stay in range and consistent with FanMode.
func FuzzFan(f *testing.F) {
	f.Add(uint8(0), uint8(2), []byte{0x24, 0x32}, true)
	f.Add(uint8(3), uint8(0), []byte{0x15, 0x24, 0x00, 0x01, 0x29, 0x01, 0x28, 0x02, 0x18}, false)
	f.Add(uint8(1), uint8(5), []byte{0x14}, true)
	f.Fuzz(func(t *testing.T, cfg, id uint8, data []byte, write bool) {
		env, _, _ := et.Env(nil)
		s := New(env, Config{Sequence: fc.FanModeSequenceEnum(cfg % 6), SpeedMax: cfg / 6 % 4 * 5, Step: true,
			Output: func(Setting) error { return nil }})
		r := tlv.NewReader(data)
		if r.Next() != nil {
			return
		}
		if write {
			_ = s.Write(et.Ctx(), uint32(id%8), im.Replace, r)
		} else {
			_, _ = s.Invoke(et.Ctx(), uint32(id%2), r)
		}
		if !s.allowed(s.mode) {
			t.Fatalf("mode %d outside sequence %d", s.mode, s.cfg.Sequence)
		}
		if p, ok := s.percent.Get(); ok && (p > 100 || s.modeFor(p) != s.mode) || !ok && s.mode != fc.FanModeAuto {
			t.Fatalf("PercentSetting %v with mode %d", s.percent, s.mode)
		}
		if sp, ok := s.speed.Get(); ok && sp > s.cfg.SpeedMax || s.percentCurrent > 100 {
			t.Fatalf("speed %v, current %d", s.speed, s.percentCurrent)
		}
	})
}
