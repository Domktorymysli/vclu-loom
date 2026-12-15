package devices

import (
	"github.com/Domktorymysli/vclu-loom/behaviors/groups"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/onoff"
	"github.com/Domktorymysli/vclu-loom/behaviors/scenes"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
)

// Device types of the Device Library (connectedhomeip data_model/1.4.2/device_types),
// beyond endpoint.OnOffLight and endpoint.DimmableLight.
var (
	TypeOnOffPlugInUnit   = endpoint.DeviceType{ID: 0x010A, Revision: 4}
	TypeTemperatureSensor = endpoint.DeviceType{ID: 0x0302, Revision: 2}
	TypeHumiditySensor    = endpoint.DeviceType{ID: 0x0307, Revision: 2}
	TypeContactSensor     = endpoint.DeviceType{ID: 0x0015, Revision: 2}
	TypeOccupancySensor   = endpoint.DeviceType{ID: 0x0107, Revision: 4}
	TypeGenericSwitch     = endpoint.DeviceType{ID: 0x000F, Revision: 3}
)

// OnOffConfig is the application side of an on/off light or plug. The callbacks run
// outside the node loop, one call at a time per callback, with the latest value.
type OnOffConfig struct {
	SetOn    func(on bool) error     // drive the output
	Identify func(active bool) error // start or stop identification
	Effect   func(identify.Effect) error
	On       bool // default when nothing is stored yet
}

// OnOff is an On/Off Light (0x0100, OnOffLight.xml) or On/Off Plug-in Unit (0x010A,
// OnOffPlug-inUnit.xml): Identify with TriggerEffect, Groups, On/Off with Lighting
// (mandatory for both), Scenes Management.
type OnOff struct {
	*endpoint.Endpoint
	OnOff    *onoff.Server
	Identify *identify.Server
	Groups   *groups.Server
	Scenes   *scenes.Server
}

// NewOnOffLight builds an On/Off Light.
func NewOnOffLight(env *endpoint.Env, cfg OnOffConfig) *OnOff {
	return newOnOff(env, cfg, endpoint.OnOffLight, idc.IdentifyTypeLightOutput)
}

// NewOnOffPlugInUnit builds an On/Off Plug-in Unit (a socket, a relay).
func NewOnOffPlugInUnit(env *endpoint.Env, cfg OnOffConfig) *OnOff {
	return newOnOff(env, cfg, TypeOnOffPlugInUnit, idc.IdentifyTypeActuator)
}

func newOnOff(env *endpoint.Env, cfg OnOffConfig, dt endpoint.DeviceType, it idc.IdentifyTypeEnum) *OnOff {
	if cfg.Effect == nil {
		cfg.Effect = func(identify.Effect) error { return nil }
	}
	d := &OnOff{}
	d.Identify = identify.New(env, identify.Config{Type: it, Output: cfg.Identify, Effect: cfg.Effect})
	d.Groups = groups.New(env, groups.Config{Identifying: d.Identify.Identifying})
	d.Scenes = scenes.New(env, scenes.Config{})
	d.OnOff = onoff.New(env, onoff.Config{Lighting: true, OnOff: cfg.On, Output: cfg.SetOn, Scenes: d.Scenes})
	d.Scenes.Handle(d.OnOff)
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{dt}, []im.Cluster{d.Identify, d.Groups, d.OnOff, d.Scenes}...)
	return d
}
