package devices

import (
	"github.com/Domktorymysli/vclu-loom/behaviors/colorcontrol"
	"github.com/Domktorymysli/vclu-loom/behaviors/groups"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/levelcontrol"
	"github.com/Domktorymysli/vclu-loom/behaviors/onoff"
	"github.com/Domktorymysli/vclu-loom/behaviors/scenes"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
)

// TypeExtendedColorLight is the Extended Color Light device type (ExtendedColorLight.xml).
var TypeExtendedColorLight = endpoint.DeviceType{ID: 0x010D, Revision: 4}

// ColorLightConfig is the application side of a color light (an RGB or RGBW LED module).
// The callbacks run outside the node loop, one call at a time per callback, with the
// latest value. SetColor gets the color at full brightness; Color.RGB and Color.RGBW give
// the channels, the level (SetLevel) scales them.
type ColorLightConfig struct {
	SetOn    func(on bool) error
	SetLevel func(level uint8) error // 1-254
	SetColor func(c colorcontrol.Color) error
	Identify func(active bool) error
	Effect   func(identify.Effect) error
	// Color temperature range of the light; 0 is 153 and 500 mireds (6500 K to 2000 K).
	MinMireds, MaxMireds uint16
	// Defaults when nothing is stored.
	On    bool
	Level uint8 // 0 means 254
	Color dm.Optional[colorcontrol.Color]
}

// ColorLight is an Extended Color Light endpoint (device type 0x010D rev 4): Identify,
// Groups, Scenes Management, On/Off with Lighting, Level Control with OnOff and Lighting,
// Color Control with HueSaturation, XY and ColorTemperature (XY and CT are mandatory for
// the device type; EnhancedHue and ColorLoop are not implemented).
type ColorLight struct {
	*endpoint.Endpoint
	OnOff    *onoff.Server
	Level    *levelcontrol.Server
	Color    *colorcontrol.Server
	Identify *identify.Server
	Groups   *groups.Server
	Scenes   *scenes.Server
}

// NewExtendedColorLight builds the endpoint. Color temperature follows the level while
// Level Control's Options has CoupleColorTempToLevel (Color Control 3.2.7.22).
func NewExtendedColorLight(env *endpoint.Env, cfg ColorLightConfig) *ColorLight {
	if cfg.Level == 0 {
		cfg.Level = levelcontrol.MaxLevel
	}
	if cfg.MinMireds == 0 {
		cfg.MinMireds = 153
	}
	if cfg.MaxMireds == 0 {
		cfg.MaxMireds = 500
	}
	if cfg.Effect == nil {
		cfg.Effect = func(identify.Effect) error { return nil }
	}
	l := &ColorLight{}
	l.Identify = identify.New(env, identify.Config{Type: idc.IdentifyTypeLightOutput, Output: cfg.Identify, Effect: cfg.Effect})
	l.Groups = groups.New(env, groups.Config{Identifying: l.Identify.Identifying})
	l.Scenes = scenes.New(env, scenes.Config{})
	l.OnOff = onoff.New(env, onoff.Config{Lighting: true, OnOff: cfg.On, Output: cfg.SetOn, Scenes: l.Scenes})
	l.Level = levelcontrol.New(env, levelcontrol.Config{Lighting: true, OnOff: l.OnOff, OnOffFeature: true,
		InitialLevel: dm.NonNull(cfg.Level), Output: cfg.SetLevel, OnOffTransitionTime: dm.Some[uint16](0)})
	l.Color = colorcontrol.New(env, colorcontrol.Config{Features: colorcontrol.Supported, OnOff: l.OnOff,
		PhysicalMinMireds: cfg.MinMireds, PhysicalMaxMireds: cfg.MaxMireds, Initial: cfg.Color, Output: cfg.SetColor})
	l.Level.OnCoupledLevel(l.Color.CoupleColorTempToLevel)
	l.Scenes.Handle(l.OnOff)
	l.Scenes.Handle(l.Level)
	l.Scenes.Handle(l.Color)
	l.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeExtendedColorLight},
		[]im.Cluster{l.Identify, l.Groups, l.OnOff, l.Level, l.Color, l.Scenes}...)
	return l
}
