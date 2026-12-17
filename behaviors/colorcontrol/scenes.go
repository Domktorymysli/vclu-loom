package colorcontrol

import (
	"time"

	cc "github.com/Domktorymysli/vclu-loom/clusters/colorcontrol"
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
)

// Scene extension fields (3.2.7, scene quality; Scenes Management 1.4.9.4), as CHIP's
// ColorControlCluster scene handler: the attributes of the supported features plus
// EnhancedColorMode, which says which of them a recall applies.

func pair8(a cc.AttributeID, v uint8) sm.AttributeValuePairStruct {
	return sm.AttributeValuePairStruct{AttributeID: dm.AttributeID(a), ValueUnsigned8: dm.Some(v)}
}

func pair16(a cc.AttributeID, v uint16) sm.AttributeValuePairStruct {
	return sm.AttributeValuePairStruct{AttributeID: dm.AttributeID(a), ValueUnsigned16: dm.Some(v)}
}

// SceneSave returns the scene extension field values: the current mode's values, 0 for
// the attributes of other modes (CHIP converts nothing here either).
func (s *Server) SceneSave() []sm.AttributeValuePairStruct {
	var out []sm.AttributeValuePairStruct
	c := s.c
	only := func(m cc.ColorModeEnum, v Color) Color {
		if c.Mode == m {
			return c
		}
		return v
	}
	if s.has(cc.FeatureXY) {
		v := only(cc.ColorModeCurrentXAndCurrentY, Color{})
		out = append(out, pair16(cc.AttributeCurrentX, v.X), pair16(cc.AttributeCurrentY, v.Y))
	}
	if s.has(cc.FeatureHueSaturation) {
		v := only(cc.ColorModeCurrentHueAndCurrentSaturation, Color{})
		out = append(out, pair8(cc.AttributeCurrentHue, v.Hue), pair8(cc.AttributeCurrentSaturation, v.Saturation))
	}
	if s.has(cc.FeatureColorTemperature) {
		out = append(out, pair16(cc.AttributeColorTemperatureMireds, only(cc.ColorModeColorTemperatureMireds, Color{}).Mireds))
	}
	return append(out, pair8(cc.AttributeEnhancedColorMode, uint8(c.Mode)))
}

// sceneU16 is endpoint.SceneU8 for a ValueUnsigned16 pair.
func sceneU16(p sm.AttributeValuePairStruct, max uint16) (uint16, error) {
	v, ok := p.ValueUnsigned16.Get()
	if !ok || p.ValueUnsigned8.Present() || p.ValueSigned8.Present() || p.ValueSigned16.Present() ||
		p.ValueUnsigned32.Present() || p.ValueSigned32.Present() || p.ValueUnsigned64.Present() || p.ValueSigned64.Present() {
		return 0, im.InvalidCommand
	}
	if v > max {
		return 0, im.ConstraintError
	}
	return v, nil
}

// SceneValidate checks the pairs of an AddScene: each value in its attribute's range
// (CHIP ColorControlValidator), and the attributes of the EnhancedColorMode the set
// names present (3.2.7.1.1; CHIP SerializeAdd).
func (s *Server) SceneValidate(pairs []sm.AttributeValuePairStruct) error {
	seen := map[cc.AttributeID]bool{}
	mode := -1
	for _, p := range pairs {
		a := cc.AttributeID(p.AttributeID)
		var err error
		switch a {
		case cc.AttributeCurrentX, cc.AttributeCurrentY, cc.AttributeColorTemperatureMireds:
			_, err = sceneU16(p, MaxXY)
		case cc.AttributeCurrentHue, cc.AttributeCurrentSaturation:
			_, err = endpoint.SceneU8(p, MaxSaturation)
		case cc.AttributeEnhancedColorMode:
			var v uint8
			v, err = endpoint.SceneU8(p, uint8(cc.EnhancedColorModeEnhancedCurrentHueAndCurrentSaturation))
			mode = int(v)
		case cc.AttributeEnhancedCurrentHue, cc.AttributeColorLoopTime:
			_, err = sceneU16(p, 0xFFFF)
		case cc.AttributeColorLoopActive:
			_, err = endpoint.SceneU8(p, 0xFF)
		case cc.AttributeColorLoopDirection:
			_, err = endpoint.SceneU8(p, uint8(cc.ColorLoopDirectionIncrement))
		default:
			return im.UnsupportedAttribute
		}
		if err != nil {
			return err
		}
		seen[a] = true
	}
	var need []cc.AttributeID
	switch cc.EnhancedColorModeEnum(mode) {
	case cc.EnhancedColorModeCurrentHueAndCurrentSaturation:
		need = []cc.AttributeID{cc.AttributeCurrentHue, cc.AttributeCurrentSaturation}
	case cc.EnhancedColorModeCurrentXAndCurrentY:
		need = []cc.AttributeID{cc.AttributeCurrentX, cc.AttributeCurrentY}
	case cc.EnhancedColorModeColorTemperatureMireds:
		need = []cc.AttributeID{cc.AttributeColorTemperatureMireds}
	case cc.EnhancedColorModeEnhancedCurrentHueAndCurrentSaturation:
		need = []cc.AttributeID{cc.AttributeEnhancedCurrentHue, cc.AttributeCurrentSaturation}
	}
	for _, a := range need {
		if !seen[a] {
			return im.InvalidCommand
		}
	}
	return nil
}

// SceneApply recalls the color of the scene's EnhancedColorMode over d, also while off.
// Pairs of attributes the endpoint does not have are ignored; a mode it does not
// support fails the recall (CHIP ApplyScene).
func (s *Server) SceneApply(pairs []sm.AttributeValuePairStruct, d time.Duration) error {
	var c Color
	mode := cc.EnhancedColorModeCurrentHueAndCurrentSaturation
	applicable := false
	for _, p := range pairs {
		v8, v16 := p.ValueUnsigned8.Or(0), p.ValueUnsigned16.Or(0)
		switch cc.AttributeID(p.AttributeID) {
		case cc.AttributeCurrentX:
			if !s.has(cc.FeatureXY) {
				continue
			}
			c.X = v16
		case cc.AttributeCurrentY:
			if !s.has(cc.FeatureXY) {
				continue
			}
			c.Y = v16
		case cc.AttributeCurrentHue:
			if !s.has(cc.FeatureHueSaturation) {
				continue
			}
			c.Hue = v8
		case cc.AttributeCurrentSaturation:
			if !s.has(cc.FeatureHueSaturation) {
				continue
			}
			c.Saturation = v8
		case cc.AttributeColorTemperatureMireds:
			if !s.has(cc.FeatureColorTemperature) {
				continue
			}
			c.Mireds = v16
		case cc.AttributeEnhancedColorMode:
			if v8 > uint8(cc.EnhancedColorModeEnhancedCurrentHueAndCurrentSaturation) {
				return im.Failure
			}
			mode = cc.EnhancedColorModeEnum(v8)
		default:
			continue
		}
		applicable = true
	}
	if !applicable {
		return nil
	}
	c.Mode = cc.ColorModeEnum(mode)
	if mode > cc.EnhancedColorModeColorTemperatureMireds || !s.supports(c.Mode) {
		return im.Failure
	}
	c = s.clamp(c)
	s.switchMode(c.Mode)
	switch c.Mode {
	case cc.ColorModeCurrentHueAndCurrentSaturation:
		s.moveHS(c.Hue, c.Saturation, d)
	case cc.ColorModeCurrentXAndCurrentY:
		s.moveXY(c.X, c.Y, d, d)
	case cc.ColorModeColorTemperatureMireds:
		s.moveCT(c.Mireds, d)
	}
	return nil
}
