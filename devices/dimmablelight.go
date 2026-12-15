// Package devices composes endpoints from the Device Library: device type, its
// required cluster servers and their links (On/Off drives Level Control, Identify
// gates Groups AddGroupIfIdentifying). matter.js counterpart: node/src/devices.
//
// The API is provisional (docs/notes/app-api.md).
package devices

import (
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

// LightConfig is the application side of a light. The callbacks run outside the
// node loop, one call at a time per callback, with the latest value.
type LightConfig struct {
	SetOn    func(on bool) error     // drive the lamp on or off
	SetLevel func(level uint8) error // drive the dimmer, 1-254
	Identify func(active bool) error // start or stop identification (blink)
	Effect   func(identify.Effect) error
	// Defaults when nothing is stored yet.
	On    bool
	Level uint8 // 0 means 254
}

// DimmableLight is a Dimmable Light endpoint (device type 0x0101 rev 3, data_model/1.4.2 DimmableLight.xml).
type DimmableLight struct {
	*endpoint.Endpoint
	OnOff    *onoff.Server
	Level    *levelcontrol.Server
	Identify *identify.Server
	Groups   *groups.Server
	Scenes   *scenes.Server
}

// NewDimmableLight builds the endpoint: Identify (with TriggerEffect), Groups, On/Off
// with Lighting, Level Control with OnOff and Lighting, Scenes Management.
func NewDimmableLight(env *endpoint.Env, cfg LightConfig) *DimmableLight {
	if cfg.Level == 0 {
		cfg.Level = levelcontrol.MaxLevel
	}
	if cfg.Effect == nil {
		cfg.Effect = func(identify.Effect) error { return nil }
	}
	l := &DimmableLight{}
	l.Identify = identify.New(env, identify.Config{Type: idc.IdentifyTypeLightOutput, Output: cfg.Identify, Effect: cfg.Effect})
	l.Groups = groups.New(env, groups.Config{Identifying: l.Identify.Identifying})
	l.Scenes = scenes.New(env, scenes.Config{})
	l.OnOff = onoff.New(env, onoff.Config{Lighting: true, OnOff: cfg.On, Output: cfg.SetOn, Scenes: l.Scenes})
	l.Level = levelcontrol.New(env, levelcontrol.Config{Lighting: true, OnOff: l.OnOff, OnOffFeature: true,
		InitialLevel: dm.NonNull(cfg.Level), Output: cfg.SetLevel,
		OnOffTransitionTime: dm.Some[uint16](0)})
	l.Scenes.Handle(l.OnOff)
	l.Scenes.Handle(l.Level)
	l.Endpoint = endpoint.New(env, []endpoint.DeviceType{endpoint.DimmableLight},
		[]im.Cluster{l.Identify, l.Groups, l.OnOff, l.Level, l.Scenes}...)
	return l
}
