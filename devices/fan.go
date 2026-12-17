package devices

import (
	"github.com/Domktorymysli/vclu-loom/behaviors/fancontrol"
	"github.com/Domktorymysli/vclu-loom/behaviors/groups"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	fc "github.com/Domktorymysli/vclu-loom/clusters/fancontrol"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	"github.com/Domktorymysli/vclu-loom/endpoint"
	"github.com/Domktorymysli/vclu-loom/im"
)

// TypeFan is the Fan device type (Fan.xml).
var TypeFan = endpoint.DeviceType{ID: 0x002B, Revision: 3}

// FanConfig is the application side of a fan. SetFan runs outside the node loop, one call at
// a time, with the latest setting.
type FanConfig struct {
	// SetFan drives the fan: Percent 0-100 (0 is off), null in Auto; Speed with SpeedMax only.
	SetFan   func(fancontrol.Setting) error
	Identify func(active bool) error // nil: nothing to show
	// Sequence is FanModeSequence; the zero value is Off/Low/Medium/High. An Auto sequence
	// lets controllers choose Auto (SetFan gets a null Percent).
	Sequence fc.FanModeSequenceEnum
	SpeedMax uint8 // above 0: MultiSpeed with speeds 1..SpeedMax
	Step     bool  // the Step command
}

// Fan is a Fan endpoint (0x002B): Identify, Groups and Fan Control. Report the fan's
// setting with FanControl.Report (percent) and what it runs at with FanControl.ReportCurrent.
type Fan struct {
	*endpoint.Endpoint
	Identify   *identify.Server
	Groups     *groups.Server
	FanControl *fancontrol.Server
}

// NewFan builds a Fan.
func NewFan(env *endpoint.Env, cfg FanConfig) *Fan {
	d := &Fan{}
	d.Identify = identify.New(env, identify.Config{Type: idc.IdentifyTypeActuator, Output: cfg.Identify})
	d.Groups = groups.New(env, groups.Config{Identifying: d.Identify.Identifying})
	d.FanControl = fancontrol.New(env, fancontrol.Config{Sequence: cfg.Sequence, SpeedMax: cfg.SpeedMax, Step: cfg.Step, Output: cfg.SetFan})
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeFan}, []im.Cluster{d.Identify, d.Groups, d.FanControl}...)
	return d
}
